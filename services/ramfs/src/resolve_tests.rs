// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Fixtures use the live RAM backend before public mutation methods exist.
extern crate std;
use crate::authority::{Binding, Identity};
use crate::resolve::{Progress, Resolve};
use crate::storage::tests_support::OneBucket;
use crate::storage::{Pin, ROOT, Root, SYMLINK, Token};
use crate::{DIR, Fds, REG, Ram};
use proto_process::{Credentials, ExpenditureRoot, Groups, LoaderOf, ResourceLimits, WhoReply};
use std::format;
const ROOT_ACCOUNT: Root = Root {
    id: 300,
    generation: 1,
};
const OWNER: Identity = Identity {
    uid: 11,
    gid: 22,
    groups: Groups::EMPTY,
};
const ADMIN: Identity = Identity {
    uid: 0,
    gid: 0,
    groups: Groups::EMPTY,
};
fn create(r: &mut Ram<'_>, parent: Token, name: &[u8], kind: u32, mode: u32) -> Token {
    let pending = r
        .storage
        .reserve(ROOT_ACCOUNT, parent, name, (kind, mode, 11, 22))
        .unwrap();
    r.storage.commit(pending).unwrap()
}
fn finish(r: &mut Ram<'_>, job: &mut Resolve, identity: Identity) -> Result<Token, u32> {
    for _ in 0..20000 {
        if let Progress::Found(token) = job.step(&mut r.storage, identity)? {
            return Ok(token);
        }
    }
    panic!("bounded fixture failed to terminate");
}
fn walk(r: &mut Ram<'_>, path: &[u8], identity: Identity) -> Result<Token, u32> {
    let mut job = Resolve::new(&mut r.storage, path, ROOT, identity, true)?;
    let result = finish(r, &mut job, identity);
    job.release(&mut r.storage);
    result
}

fn intent_ready(
    r: &mut Ram<'_>,
    resolver: &mut Resolve,
    identity: Identity,
) -> Result<(Progress, usize), u32> {
    for step in 1..2000 {
        let progress = resolver.step(&mut r.storage, identity)?;
        if progress != Progress::More {
            return Ok((progress, step));
        }
    }
    panic!("bounded intent fixture failed to terminate");
}

#[test]
fn create_intent_retains_missing_edge_and_restarts_before_publication() {
    use crate::resolve::Intent;
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let parent = create(&mut r, ROOT, b"parent", DIR, 0o755);
    let intent = Intent::Open {
        flags: proto_fs::CREATE | proto_fs::READ_WRITE,
    };
    let before = r.storage.node(parent).unwrap().pins;
    let mut resolver =
        Resolve::with_intent(&mut r.storage, b"/parent/\xff", ROOT, OWNER, intent).unwrap();
    let (progress, steps) = intent_ready(&mut r, &mut resolver, OWNER).unwrap();
    assert_eq!(progress, Progress::Missing(parent));
    // One step for a component, however many names the table holds.
    assert!(steps <= 3);
    let proof = resolver.result_proof(&r.storage, OWNER, intent).unwrap();
    assert_eq!(proof.parent, parent);
    assert_eq!(proof.leaf, b"\xff");
    assert_eq!(proof.target, None);
    assert_eq!(resolver.proof(&r.storage, OWNER), Err(proto_fs::PERMISSION));
    assert!(!proof.trailing_slash);
    assert!(
        resolver
            .result_proof(&r.storage, OWNER, Intent::DirectoryCreate)
            .is_err()
    );
    assert_eq!(
        r.storage.node(parent).unwrap().pins[Pin::Pending as usize],
        before[Pin::Pending as usize] + 1
    );
    let new = create(&mut r, parent, b"\xff", REG, 0o600);
    assert!(resolver.result_proof(&r.storage, OWNER, intent).is_err());
    assert_eq!(resolver.step(&mut r.storage, OWNER), Ok(Progress::More));
    assert_eq!(
        intent_ready(&mut r, &mut resolver, OWNER).unwrap().0,
        Progress::Found(new)
    );
    let proof = resolver.result_proof(&r.storage, OWNER, intent).unwrap();
    assert_eq!(
        (proof.parent, proof.leaf, proof.target),
        (parent, b"\xff".as_slice(), Some(new))
    );
    resolver.release(&mut r.storage);
    assert_eq!(r.storage.node(parent).unwrap().pins, before);
    assert_eq!(
        r.storage.node(new).unwrap().pins,
        [0; crate::storage::PIN_KINDS]
    );
}

#[test]
fn create_intent_requires_search_and_absence_only_at_final_component() {
    use crate::resolve::Intent;
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    create(&mut r, ROOT, b"denied", DIR, 0);
    let intent = Intent::Open {
        flags: proto_fs::CREATE,
    };
    for (path, error) in [
        (b"/absent/child".as_slice(), proto_fs::NO_ENTRY),
        (b"/absent/", proto_fs::NO_ENTRY),
        (b"/denied/.", proto_fs::ACCESS_DENIED),
        (b"/denied/../new", proto_fs::ACCESS_DENIED),
    ] {
        let mut resolver = Resolve::with_intent(&mut r.storage, path, ROOT, OWNER, intent).unwrap();
        assert_eq!(intent_ready(&mut r, &mut resolver, OWNER), Err(error));
        resolver.release(&mut r.storage);
    }
    let mut directory = Resolve::with_intent(
        &mut r.storage,
        b"/new/",
        ROOT,
        OWNER,
        Intent::DirectoryCreate,
    )
    .unwrap();
    assert_eq!(
        intent_ready(&mut r, &mut directory, OWNER).unwrap().0,
        Progress::Missing(ROOT)
    );
    assert!(
        directory
            .result_proof(&r.storage, OWNER, Intent::DirectoryCreate)
            .unwrap()
            .trailing_slash
    );
    directory.release(&mut r.storage);
    assert_eq!(
        r.storage.node(ROOT).unwrap().pins,
        [0; crate::storage::PIN_KINDS]
    );
}

#[test]
fn exclusive_intent_captures_dangling_symlink_and_existing_naming_edge() {
    use crate::resolve::Intent;
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let link = create(&mut r, ROOT, b"dangling", SYMLINK, 0o777);
    r.storage.write(link, ROOT_ACCOUNT, 0, b"/missing").unwrap();
    let exclusive = Intent::Open {
        flags: proto_fs::CREATE | proto_fs::EXCLUSIVE,
    };
    for path in [b"/dangling".as_slice(), b"/dangling/"] {
        let mut resolver =
            Resolve::with_intent(&mut r.storage, path, ROOT, OWNER, exclusive).unwrap();
        assert_eq!(
            intent_ready(&mut r, &mut resolver, OWNER).unwrap().0,
            Progress::Found(link)
        );
        let proof = resolver.result_proof(&r.storage, OWNER, exclusive).unwrap();
        assert_eq!(
            (proof.parent, proof.leaf, proof.target),
            (ROOT, b"dangling".as_slice(), Some(link))
        );
        resolver.release(&mut r.storage);
    }
    let normal = Intent::Open {
        flags: proto_fs::CREATE,
    };
    let mut resolver =
        Resolve::with_intent(&mut r.storage, b"/dangling", ROOT, OWNER, normal).unwrap();
    assert_eq!(
        intent_ready(&mut r, &mut resolver, OWNER).unwrap().0,
        Progress::Missing(ROOT)
    );
    assert_eq!(
        resolver
            .result_proof(&r.storage, OWNER, normal)
            .unwrap()
            .leaf,
        b"missing"
    );
    resolver.release(&mut r.storage);
    assert_eq!(
        r.storage.node(link).unwrap().pins,
        [0; crate::storage::PIN_KINDS]
    );
    assert_eq!(
        r.storage.node(ROOT).unwrap().pins,
        [0; crate::storage::PIN_KINDS]
    );
}
fn who() -> WhoReply {
    WhoReply {
        ceiling: 31,
        pid: 300,
        credentials: Credentials::NOBODY,
        generation: 1,
        loader: None,
        index: 44,
        ctty: None,
        image: 1,
        groups: Groups::EMPTY,
        limits: ResourceLimits::initial(2 * 1024 * 1024),
        root: ExpenditureRoot {
            pid: 300,
            generation: 1,
        },
    }
}
#[test]
fn retained_handoff_preserves_real_capture_until_genuine_startup_bind() {
    use crate::authority::{Admission, BindingPurpose};
    use proto_process::{RetainedLoaderReply, RetainedLoaderState};
    let old = WhoReply {
        loader: Some(LoaderOf {
            image: 1,
            ticket: 7,
        }),
        ..who()
    };
    let handoff = RetainedLoaderReply {
        state: RetainedLoaderState::Handoff,
        who: WhoReply {
            generation: 2,
            ..old
        },
    };
    let mut wire = proto_wire::Writer::new();
    handoff.write(&mut wire).unwrap();
    assert_eq!(wire.as_bytes().len(), 8 + proto_process::WHO_LEN);
    assert!(WhoReply::read(wire.as_bytes()).is_err());
    let mut admission = Admission::RetainedWire(wire.as_bytes().try_into().unwrap());
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut fds = Fds {
        binding: Binding::Pending(old),
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let file = create(&mut ram, ROOT, b"handoff", REG, 0o600);
    let fd = ram
        .open_token(&mut fds, file, proto_fs::READ_ONLY, OWNER)
        .unwrap();
    ram.set_cwd_token(&mut fds, ROOT).unwrap();
    let capture = ram.description_token(&fds, fd).unwrap();
    ram.begin_binding(&mut fds).unwrap();
    admission.decode().unwrap();
    admission.validate_retained(fds.binding, 2).unwrap();
    assert!(matches!(admission, Admission::RetainedValidated(_)));
    assert_eq!(fds.binding, Binding::Pending(old));
    fds.binding = fds.binding.retained_refresh(&handoff).unwrap();
    ram.complete_binding(&mut fds, 0);
    assert!(!fds.binding.valid(2));
    assert_eq!(fds.binding.identity(false), Err(proto_fs::PERMISSION));
    assert_eq!(fds.binding.identity(true), Err(proto_fs::PERMISSION));
    assert_eq!(ram.description_token(&fds, fd), Ok(capture));
    assert_eq!(fds.cwd, Some(ROOT));
    assert_eq!(
        fds.binding.bind(Some(handoff.who), true),
        Err(proto_fs::PERMISSION)
    );
    let real = WhoReply {
        loader: None,
        generation: 3,
        ..old
    };
    let mut candidate = Admission::Vouched(real);
    ram.begin_binding(&mut fds).unwrap();
    candidate
        .validate(fds.binding, BindingPurpose::Candidate, false, 3)
        .unwrap();
    assert!(matches!(fds.binding, Binding::Handoff(_)));
    fds.binding.bind(Some(real), false).unwrap();
    ram.complete_binding(&mut fds, 0);
    assert!(fds.binding.valid(3));
    assert_eq!(fds.binding.snapshot(), Some(real));
    assert_eq!(ram.description_token(&fds, fd), Ok(capture));
    assert_eq!(fds.cwd, Some(ROOT));
    assert_eq!(ram.storage.preparations_used(), 0);
}
#[test]
fn refreshed_capture_preserves_authority_class_and_retained_descriptions() {
    let parent = who();
    let pending = WhoReply {
        loader: Some(LoaderOf {
            ticket: 7,
            image: parent.image,
        }),
        ..parent
    };
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut fds = Fds::default();
    let fd = ram
        .open(&mut fds, "/tmp/probe", proto_fs::READ_WRITE)
        .unwrap();
    ram.set_cwd_token(&mut fds, ROOT).unwrap();
    let description = ram.description_token(&fds, fd).unwrap();
    let usage = ram.storage.usage(ROOT_ACCOUNT);
    for original in [
        Binding::Inherited(parent),
        Binding::Active(parent),
        Binding::Pending(pending),
    ] {
        fds.binding = original;
        let old = original.snapshot().unwrap();
        let fresh = WhoReply {
            generation: 2,
            ..old
        };
        fds.binding = original.refreshed(&fresh).unwrap();
        assert_eq!(fds.binding.snapshot(), Some(fresh));
        assert_eq!(
            core::mem::discriminant(&fds.binding),
            core::mem::discriminant(&original)
        );
        if matches!(original, Binding::Inherited(_)) {
            assert_eq!(fds.binding.identity(false), Err(proto_fs::PERMISSION));
        }
        assert_eq!(ram.description_token(&fds, fd), Ok(description));
        assert_eq!(fds.cwd, Some(ROOT));
        assert_eq!(ram.storage.usage(ROOT_ACCOUNT), usage);
        for changed in [
            WhoReply {
                pid: fresh.pid + 1,
                ..fresh
            },
            WhoReply {
                image: fresh.image + 1,
                ..fresh
            },
            WhoReply {
                index: fresh.index + 1,
                ..fresh
            },
            WhoReply {
                loader: None,
                ..pending
            },
            WhoReply {
                generation: proto_process::GENERATION_DEAD,
                ..fresh
            },
        ] {
            if changed == fresh {
                continue;
            }
            assert_eq!(
                Binding::Pending(pending).refreshed(&changed),
                Err(proto_fs::PERMISSION)
            );
        }
    }
    ram.release(&mut fds);
}
#[test]
fn refresh_checks_every_capture_class_without_changing_the_old_snapshot() {
    let active = who();
    let pending = WhoReply {
        loader: Some(LoaderOf {
            ticket: 7,
            image: active.image,
        }),
        ..active
    };
    for original in [
        Binding::Active(active),
        Binding::Inherited(active),
        Binding::Pending(pending),
    ] {
        let old = original.snapshot().unwrap();
        let mut fresh = WhoReply {
            generation: old.generation + 1,
            ..old
        };
        fresh.credentials.euid = 123;
        let refreshed = original.refreshed(&fresh).unwrap();
        assert_eq!(refreshed.snapshot(), Some(fresh));
        assert_eq!(
            core::mem::discriminant(&refreshed),
            core::mem::discriminant(&original)
        );
        for invalid in [
            WhoReply {
                pid: old.pid + 1,
                ..fresh
            },
            WhoReply {
                index: old.index + 1,
                ..fresh
            },
            WhoReply {
                image: old.image + 1,
                ..fresh
            },
            WhoReply {
                root: ExpenditureRoot {
                    pid: old.root.pid + 1,
                    ..old.root
                },
                ..fresh
            },
            WhoReply {
                root: ExpenditureRoot {
                    generation: old.root.generation + 1,
                    ..old.root
                },
                ..fresh
            },
            WhoReply {
                generation: 0,
                ..fresh
            },
            WhoReply {
                generation: proto_process::GENERATION_DEAD | fresh.generation,
                ..fresh
            },
            WhoReply {
                loader: if old.loader.is_some() {
                    None
                } else {
                    pending.loader
                },
                ..fresh
            },
        ] {
            assert_eq!(original.refreshed(&invalid), Err(proto_fs::PERMISSION));
            assert_eq!(original.snapshot(), Some(old));
        }
        if let Some(loader) = old.loader {
            for changed in [
                LoaderOf {
                    ticket: loader.ticket + 1,
                    ..loader
                },
                LoaderOf {
                    image: loader.image + 1,
                    ..loader
                },
            ] {
                assert_eq!(
                    original.refreshed(&WhoReply {
                        loader: Some(changed),
                        ..fresh
                    }),
                    Err(proto_fs::PERMISSION)
                );
            }
        }
    }
    for original in [Binding::Unbound, Binding::Boot, Binding::Cleanup] {
        assert_eq!(original.refreshed(&active), Err(proto_fs::PERMISSION));
    }
}

#[test]
fn binding_retains_vouched_identity_image_and_root() {
    let mut binding = Binding::Unbound;
    assert_eq!(binding.bind(None, false), Err(proto_fs::PERMISSION));
    let mut w = who();
    binding.bind(Some(w), false).unwrap();
    assert!(binding.valid(1));
    assert!(!binding.valid(2));
    w.credentials.euid = 11;
    w.generation = 2;
    binding.bind(Some(w), false).unwrap();
    assert_eq!(binding.identity(false).unwrap().uid, 11);
    for changed in [
        WhoReply {
            ceiling: 31,
            pid: 301,
            ..w
        },
        WhoReply {
            ceiling: 31,
            image: 2,
            ..w
        },
        WhoReply {
            ceiling: 31,
            index: 45,
            ..w
        },
        WhoReply {
            root: ExpenditureRoot {
                pid: 301,
                generation: 1,
            },
            ..w
        },
    ] {
        assert_eq!(
            binding.bind(Some(changed), false),
            Err(proto_fs::PERMISSION)
        );
    }
    assert_eq!(binding.snapshot(), Some(w));
    binding = Binding::Cleanup;
    assert_eq!(binding.bind(Some(w), false), Err(proto_fs::PERMISSION));
    assert!(binding.identity(false).is_err());
    let pending = WhoReply {
        loader: Some(LoaderOf {
            ticket: 9,
            image: 2,
        }),
        image: 2,
        ..w
    };
    binding = Binding::Unbound;
    assert!(binding.bind(Some(pending), false).is_err());
    binding.bind(Some(pending), true).unwrap();
    assert!(
        binding
            .bind(
                Some(WhoReply {
                    loader: Some(LoaderOf {
                        ticket: 10,
                        image: 2
                    }),
                    ..pending
                }),
                true
            )
            .is_err()
    );
    binding
        .bind(
            Some(WhoReply {
                loader: None,
                ..pending
            }),
            false,
        )
        .unwrap();
    assert!(matches!(binding, Binding::Active(_)));
}
#[test]
fn inherited_clone_denies_effects_and_rebinds_only_with_same_expenditure_root() {
    let parent = who();
    let mut inherited = Binding::Inherited(parent);
    assert!(!inherited.valid(parent.generation));
    assert!(inherited.identity(false).is_err());
    let child = WhoReply {
        pid: 301,
        index: 45,
        image: 2,
        ..parent
    };
    assert!(
        inherited
            .bind(
                Some(WhoReply {
                    root: ExpenditureRoot {
                        pid: 301,
                        generation: 1
                    },
                    ..child
                }),
                false
            )
            .is_err()
    );
    inherited.bind(Some(child), false).unwrap();
    assert!(inherited.valid(child.generation));
    assert_eq!(inherited.snapshot(), Some(child));
}

#[test]
fn owner_group_other_use_one_class_and_real_effective_supplementary_ids() {
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let token = create(&mut r, ROOT, b"file", REG, 0o640);
    let n = r.storage.node(token).unwrap();
    assert!(OWNER.permits(n, 6));
    assert!(
        Identity {
            uid: 33,
            gid: 22,
            ..OWNER
        }
        .permits(n, 4)
    );
    assert!(
        !Identity {
            uid: 33,
            gid: 44,
            ..OWNER
        }
        .permits(n, 4)
    );
    let mut groups = Groups::EMPTY;
    groups.count = proto_process::SUPPLEMENTARY_MAX as u32;
    groups.ids = [22; proto_process::SUPPLEMENTARY_MAX];
    assert!(
        Identity {
            uid: 33,
            gid: 44,
            groups
        }
        .permits(n, 4)
    );
    let ids = Credentials {
        uid: 33,
        gid: 44,
        euid: 11,
        egid: 22,
        suid: 55,
        sgid: 66,
    };
    assert!(!Identity::of(ids, Groups::EMPTY, true).permits(n, 4));
    assert!(Identity::of(ids, Groups::EMPTY, false).permits(n, 6));
    r.storage.node_mut(token).unwrap().mode = 0o047;
    assert!(
        !OWNER.permits(r.storage.node(token).unwrap(), 4),
        "owner cannot borrow other bits"
    );
    assert!(ADMIN.permits(r.storage.node(token).unwrap(), 6));
    r.storage.node_mut(token).unwrap().mode = 0o600;
    assert!(!ADMIN.permits(r.storage.node(token).unwrap(), 1));
    r.storage.node_mut(token).unwrap().mode |= 1;
    assert!(ADMIN.permits(r.storage.node(token).unwrap(), 1));
    let directory = create(&mut r, ROOT, b"dir", DIR, 0);
    assert!(ADMIN.permits(r.storage.node(directory).unwrap(), 1));
}
#[test]
fn traversal_checks_denied_directory_before_parent_component() {
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let denied = create(&mut r, ROOT, b"denied", DIR, 0o700);
    let allowed = create(&mut r, ROOT, b"allowed", REG, 0o644);
    let other = Identity {
        uid: 33,
        gid: 44,
        ..OWNER
    };
    assert_eq!(
        walk(&mut r, b"/denied/../allowed", other),
        Err(proto_fs::ACCESS_DENIED)
    );
    assert_eq!(walk(&mut r, b"/denied/../allowed", OWNER), Ok(allowed));
    assert_eq!(
        walk(&mut r, b"/allowed/..", OWNER),
        Err(proto_fs::NOT_DIRECTORY)
    );
    assert_eq!(walk(&mut r, b"/../../allowed", OWNER), Ok(allowed));
    assert_eq!(walk(&mut r, b"/denied/.", OWNER), Ok(denied));
}
#[test]
fn link_parent_walks_target_directory_and_preserves_invalid_utf8() {
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let a = create(&mut r, ROOT, b"a", DIR, 0o755);
    let child = create(&mut r, a, b"child", DIR, 0o755);
    let target = create(&mut r, a, b"\xff", REG, 0o644);
    let link = create(&mut r, ROOT, b"link", SYMLINK, 0o777);
    r.storage.write(link, ROOT_ACCOUNT, 0, b"a/child").unwrap();
    assert_eq!(walk(&mut r, b"/link/../\xff", OWNER), Ok(target));
    let mut nofollow = Resolve::new(&mut r.storage, b"/link", ROOT, OWNER, false).unwrap();
    assert_eq!(finish(&mut r, &mut nofollow, OWNER), Ok(link));
    nofollow.release(&mut r.storage);
    assert_eq!(walk(&mut r, b"/link/", OWNER), Ok(child));
    let absolute = create(&mut r, a, b"absolute", SYMLINK, 0o777);
    r.storage
        .write(absolute, ROOT_ACCOUNT, 0, b"/a/\xff")
        .unwrap();
    assert_eq!(walk(&mut r, b"/a/absolute", OWNER), Ok(target));
}
#[test]
fn link_limit_is_32_and_path_and_component_bounds_are_bytes() {
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let target = create(&mut r, ROOT, &[b'x'; 255], REG, 0o644);
    let mut path = std::vec![b'/'];
    path.extend_from_slice(&[b'x'; 255]);
    assert_eq!(walk(&mut r, &path, OWNER), Ok(target));
    path.push(b'x');
    assert_eq!(walk(&mut r, &path, OWNER), Err(proto_fs::NAME_TOO_LONG));
    let long = [b'/'; 511];
    assert_eq!(walk(&mut r, &long, OWNER), Ok(ROOT));
    assert_eq!(
        Resolve::new(&mut r.storage, &[b'/'; 512], ROOT, OWNER, true).err(),
        Some(proto_fs::NAME_TOO_LONG)
    );
    for i in (0..33).rev() {
        let link = create(&mut r, ROOT, format!("s{i}").as_bytes(), SYMLINK, 0o777);
        let next = if i == 32 {
            b"/".to_vec()
        } else {
            format!("s{}", i + 1).into_bytes()
        };
        r.storage.write(link, ROOT_ACCOUNT, 0, &next).unwrap();
    }
    assert_eq!(walk(&mut r, b"/s1", OWNER), Ok(ROOT));
    assert_eq!(walk(&mut r, b"/s0", OWNER), Err(proto_fs::LOOP));
}
#[test]
fn proof_restarts_after_namespace_and_authority_changes_and_retains_base() {
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let directory = create(&mut r, ROOT, b"base", DIR, 0o700);
    let file = create(&mut r, directory, b"file", REG, 0o644);
    let mut job = Resolve::new(&mut r.storage, b"file", directory, OWNER, true).unwrap();
    assert_eq!(finish(&mut r, &mut job, OWNER), Ok(file));
    assert_eq!(job.proof(&r.storage, OWNER), Ok(file));
    let other = Identity {
        uid: 33,
        gid: 44,
        ..OWNER
    };
    assert_eq!(job.proof(&r.storage, other), Err(proto_fs::STALE_PROOF));
    assert_eq!(job.step(&mut r.storage, other), Ok(Progress::More));
    assert_eq!(
        finish(&mut r, &mut job, other),
        Err(proto_fs::ACCESS_DENIED)
    );
    assert_eq!(finish(&mut r, &mut job, OWNER), Ok(file));
    // A walk that stands in the directory meets the change of its mode at
    // the check of its search permission; a finished proof is not touched.
    r.storage.set_attributes(directory, 0o600, 11, 22).unwrap();
    assert_eq!(job.proof(&r.storage, OWNER), Ok(file));
    r.storage.set_attributes(directory, 0o700, 11, 22).unwrap();
    // A name made in another directory changes nothing of the proof.
    create(&mut r, ROOT, b"change", REG, 0o644);
    assert_eq!(job.proof(&r.storage, OWNER), Ok(file));
    // The move of a directory does.
    r.storage.state.epoch += 1;
    assert_eq!(job.proof(&r.storage, OWNER), Err(proto_fs::STALE_PROOF));
    assert_eq!(job.step(&mut r.storage, OWNER), Ok(Progress::More));
    assert_eq!(finish(&mut r, &mut job, OWNER), Ok(file));
    // Two changes of identity and one move of a directory.
    assert_eq!(job.restarts, 3);
    let mut fds = Fds::default();
    r.set_cwd_token(&mut fds, ROOT).unwrap();
    assert_eq!(
        job.base, directory,
        "another cwd cannot change captured base"
    );
    job.release(&mut r.storage);
    r.release(&mut fds);
    let bad = Token {
        slot: directory.slot,
        generation: directory.generation + 1,
    };
    assert!(Resolve::new(&mut r.storage, b"file", bad, OWNER, true).is_err());
    let mut absolute = Resolve::new(&mut r.storage, b"/base/file", bad, OWNER, true).unwrap();
    assert_eq!(finish(&mut r, &mut absolute, OWNER), Ok(file));
    absolute.release(&mut r.storage);
    r.storage.pin(directory, Pin::Cwd).unwrap();
    r.storage.unpin(directory, Pin::Cwd).unwrap();
}
#[test]
fn two_path_preparation_uses_one_charge_and_two_independent_pinned_bases() {
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let a = create(&mut r, ROOT, b"a", DIR, 0o755);
    let b = create(&mut r, ROOT, b"b", DIR, 0o755);
    let x = create(&mut r, a, b"x", REG, 0o644);
    let y = create(&mut r, b, b"y", REG, 0o644);
    let before = r.storage.usage(ROOT_ACCOUNT);
    let charge = r.storage.charge_preparation(ROOT_ACCOUNT).unwrap();
    let mut first = Resolve::new(&mut r.storage, b"x", a, OWNER, true).unwrap();
    let mut second = Resolve::new(&mut r.storage, b"y", b, OWNER, true).unwrap();
    assert_eq!(r.storage.preparations_used(), 1);
    assert_eq!(finish(&mut r, &mut first, OWNER), Ok(x));
    assert_eq!(finish(&mut r, &mut second, OWNER), Ok(y));
    assert_eq!(first.proof(&r.storage, OWNER), Ok(x));
    assert_eq!(second.proof(&r.storage, OWNER), Ok(y));
    first.release(&mut r.storage);
    second.release(&mut r.storage);
    r.storage.release_preparation(charge);
    assert_eq!(r.storage.preparations_used(), 0);
    assert_eq!(r.storage.usage(ROOT_ACCOUNT), before);
}

#[test]
fn lost_binding_preparation_returns_its_charge_without_dropping_creator_files() {
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let file = create(&mut r, ROOT, b"captured", REG, 0o600);
    let mut creator = crate::Fds {
        root: ROOT_ACCOUNT,
        ..crate::Fds::default()
    };
    let fd = r
        .open_token(&mut creator, file, proto_fs::READ_ONLY, OWNER)
        .unwrap();
    let mut prepared = crate::Fds {
        root: ROOT_ACCOUNT,
        ..crate::Fds::default()
    };
    prepared.binding_preparation = Some(r.storage.charge_preparation(ROOT_ACCOUNT).unwrap());
    prepared.binding_source = Some((7, 19));
    assert_eq!(r.storage.preparations_used(), 1);
    assert!(r.release_step(&mut prepared));
    assert_eq!(r.storage.preparations_used(), 0);
    assert_eq!(prepared.binding_source, None);
    assert!(r.description_token(&creator, fd).is_ok());
    assert_eq!(r.open_descriptions(), 1);
    prepared.binding_preparation = Some(r.storage.charge_preparation(ROOT_ACCOUNT).unwrap());
    r.release(&mut prepared);
    assert_eq!(r.storage.preparations_used(), 0);
    assert_eq!(r.open_descriptions(), 1);
    r.release(&mut creator);
    assert_eq!(r.open_descriptions(), 0);
}

#[test]
fn preparation_root_transfer_preserves_global_charge_at_the_full_limit() {
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let boot = crate::storage::BOOT_ROOT;
    let other = Root {
        id: 17,
        generation: 3,
    };
    let mut first = [0; 96];
    let mut second = [0; 32];
    for ticket in &mut first {
        *ticket = r.storage.charge_preparation(boot).unwrap();
    }
    for ticket in &mut second {
        *ticket = r.storage.charge_preparation(other).unwrap();
    }
    assert_eq!(r.storage.preparations_used(), 128);
    first[0] = r.storage.reassign_preparation(first[0], other).unwrap();
    assert_eq!(r.storage.preparations_used(), 128);
    assert_eq!(
        r.storage.charge_preparation(ROOT_ACCOUNT),
        Err(proto_fs::TOO_MANY_OPEN_FILES)
    );
    for ticket in first.into_iter().chain(second) {
        r.storage.release_preparation(ticket);
    }
    assert_eq!(r.storage.preparations_used(), 0);
    // Both zero-usage accounts become reusable, including retained generation.
    let renewed = Root {
        id: other.id,
        generation: other.generation + 1,
    };
    let ticket = r.storage.charge_preparation(renewed).unwrap();
    r.storage.release_preparation(ticket);
    assert_eq!(r.storage.preparations_used(), 0);
}

#[test]
fn preparation_root_transfer_refuses_a_full_share_without_losing_the_old_charge() {
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut full = [0; 96];
    for ticket in &mut full {
        *ticket = r.storage.charge_preparation(ROOT_ACCOUNT).unwrap();
    }
    let old = r
        .storage
        .charge_preparation(crate::storage::BOOT_ROOT)
        .unwrap();
    assert_eq!(
        r.storage.reassign_preparation(old, ROOT_ACCOUNT),
        Err(proto_fs::TOO_MANY_OPEN_FILES)
    );
    assert_eq!(r.storage.preparations_used(), 97);
    r.storage.release_preparation(old);
    for ticket in full {
        r.storage.release_preparation(ticket);
    }
    assert_eq!(r.storage.preparations_used(), 0);
}

#[test]
fn new_authentic_generation_invalidates_a_proof_with_unchanged_ids() {
    let mut binding = Binding::Unbound;
    let mut w = who();
    binding.bind(Some(w), false).unwrap();
    let stamp = binding.stamp();
    let identity = binding.identity(false).unwrap();
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let file = create(&mut r, ROOT, b"same-ids", REG, 0o600);
    let mut proof = Resolve::new(&mut r.storage, b"/same-ids", ROOT, OWNER, true).unwrap();
    assert_eq!(finish(&mut r, &mut proof, OWNER), Ok(file));
    w.generation += 1;
    binding.bind(Some(w), false).unwrap();
    assert_eq!(binding.identity(false).unwrap(), identity);
    assert_ne!(binding.stamp(), stamp);
    proof.invalidate();
    assert_eq!(proof.proof(&r.storage, OWNER), Err(proto_fs::STALE_PROOF));
    assert_eq!(finish(&mut r, &mut proof, OWNER), Ok(file));
    proof.release(&mut r.storage);
}

#[test]
fn paid_admission_phases_preserve_capture_and_cleanup_the_real_session() {
    use crate::authority::{Admission, BindingPurpose};
    let old = who();
    let fresh = WhoReply {
        generation: old.generation + 1,
        ..old
    };
    let mut wire = proto_wire::Writer::new();
    fresh.write(&mut wire).unwrap();
    let mut admission = Admission::Wire(wire.as_bytes().try_into().unwrap());
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut fds = Fds {
        binding: Binding::Inherited(old),
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let file = create(&mut ram, ROOT, b"phase", REG, 0o600);
    let fd = ram
        .open_token(&mut fds, file, proto_fs::READ_ONLY, OWNER)
        .unwrap();
    ram.set_cwd_token(&mut fds, ROOT).unwrap();
    let retained = ram.description_token(&fds, fd).unwrap();
    ram.begin_binding(&mut fds).unwrap();
    assert_eq!(ram.storage.preparations_used(), 1);
    admission.decode().unwrap();
    assert!(matches!(admission, Admission::Vouched(_)));
    assert_eq!(fds.binding, Binding::Inherited(old));
    admission
        .validate(
            fds.binding,
            BindingPurpose::Refresh,
            false,
            fresh.generation,
        )
        .unwrap();
    let Admission::Validated(checked) = admission else {
        panic!("separate validation phase")
    };
    assert_eq!(fds.binding, Binding::Inherited(old));
    fds.binding = fds.binding.refreshed(&checked).unwrap();
    ram.complete_binding(&mut fds, 0);
    assert_eq!(fds.binding, Binding::Inherited(fresh));
    assert_eq!(fds.binding_outcome, Some(0));
    assert_eq!(ram.storage.preparations_used(), 0);
    assert_eq!(ram.description_token(&fds, fd), Ok(retained));
    assert_eq!(fds.cwd, Some(ROOT));
    // A lost Finish reply sees the same finite journal, without another effect.
    assert_eq!(fds.binding_outcome, Some(0));
    ram.begin_binding(&mut fds).unwrap();
    assert_eq!(fds.binding_outcome, None);
    admission = Admission::Vouched(fresh);
    assert_eq!(
        admission.validate(
            fds.binding,
            BindingPurpose::Refresh,
            false,
            proto_process::GENERATION_DEAD | fresh.generation
        ),
        Err(proto_fs::PERMISSION)
    );
    ram.complete_binding(&mut fds, proto_fs::PERMISSION);
    assert_eq!(fds.binding_outcome, Some(proto_fs::PERMISSION));
    assert_eq!(ram.storage.preparations_used(), 0);
    fds.binding = Binding::Cleanup;
    assert!(ram.release_step(&mut fds));
    assert_eq!(fds.cwd, None);
    assert_eq!(ram.description_token(&fds, fd), Ok(retained));
    assert!(ram.release_step(&mut fds));
    assert_eq!(ram.description_token(&fds, fd), Err(proto_fs::BAD_FD));
    assert!(!ram.release_step(&mut fds));
    assert_eq!(ram.open_descriptions(), 0);
}

#[test]
fn binding_and_resolver_preparations_share_the_sixteen_session_slots() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut fds = Fds {
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let mut charges = [0; 16];
    for (i, charge) in charges.iter_mut().enumerate() {
        *charge = ram.storage.charge_preparation(fds.root).unwrap();
        fds.resolvers[i] = (i + 1) as u64;
    }
    assert_eq!(
        ram.begin_binding(&mut fds),
        Err(proto_fs::TOO_MANY_OPEN_FILES)
    );
    assert_eq!(ram.storage.preparations_used(), 16);
    ram.storage.release_preparation(charges[15]);
    fds.resolvers[15] = 0;
    ram.begin_binding(&mut fds).unwrap();
    assert_eq!(ram.storage.preparations_used(), 16);
    assert_eq!(
        ram.begin_binding(&mut fds),
        Err(proto_fs::TOO_MANY_OPEN_FILES)
    );
    ram.complete_binding(&mut fds, proto_fs::PERMISSION);
    assert_eq!(ram.storage.preparations_used(), 15);
    assert_eq!(fds.binding_outcome, Some(proto_fs::PERMISSION));
    for charge in &charges[..15] {
        ram.storage.release_preparation(*charge);
    }
    assert_eq!(ram.storage.preparations_used(), 0);
}

#[test]
fn cleanup_audit_preserves_real_capture_and_proofs_at_every_preparation_limit() {
    use crate::authority::{Admission, AuditStep, BindingPurpose, CleanupAudit};
    for limit in [16, 96, 128] {
        let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
        let old = who();
        let fresh = WhoReply {
            generation: old.generation + 1,
            credentials: Credentials {
                euid: 65533,
                ..old.credentials
            },
            ..old
        };
        let mut fds = Fds {
            binding: Binding::Active(old),
            root: ROOT_ACCOUNT,
            ..Fds::default()
        };
        let file = create(&mut ram, ROOT, b"audit-live", REG, 0o600);
        let fd = ram
            .open_token(&mut fds, file, proto_fs::READ_ONLY, OWNER)
            .unwrap();
        ram.set_cwd_token(&mut fds, ROOT).unwrap();
        let retained = ram.description_token(&fds, fd).unwrap();
        let stamp = fds.binding.stamp();
        let mut jobs = std::vec::Vec::new();
        let mut charges = std::vec::Vec::new();
        for i in 0..limit {
            let root = if i < 96 {
                ROOT_ACCOUNT
            } else {
                Root {
                    id: 301,
                    generation: 1,
                }
            };
            charges.push(ram.storage.charge_preparation(root).unwrap());
            if limit == 16 {
                let mut job =
                    Resolve::new(&mut ram.storage, b"/audit-live", ROOT, OWNER, true).unwrap();
                assert_eq!(finish(&mut ram, &mut job, OWNER), Ok(file));
                jobs.push(job);
                fds.resolvers[i] = 256 + i as u64;
            }
        }
        assert_eq!(
            ram.begin_binding(&mut fds),
            Err(proto_fs::TOO_MANY_OPEN_FILES)
        );
        let mut audit = CleanupAudit::default();
        let mut admission = Admission::Unvouched;
        audit.start(&mut admission, fresh.generation);
        let mut wire = proto_wire::Writer::new();
        fresh.write(&mut wire).unwrap();
        admission = Admission::Wire(wire.as_bytes().try_into().unwrap());
        assert_eq!(
            audit.step(fds.binding, &mut admission, fresh.generation),
            AuditStep::Advance
        );
        assert_eq!(
            audit.step(fds.binding, &mut admission, fresh.generation),
            AuditStep::Advance
        );
        assert_eq!(
            audit.step(fds.binding, &mut admission, fresh.generation),
            AuditStep::Alive
        );
        assert!(audit.cached(fresh.generation));
        assert!(!audit.cached(fresh.generation + 1));
        assert_eq!(fds.binding, Binding::Active(old));
        assert_eq!(fds.binding.stamp(), stamp);
        assert_eq!(ram.description_token(&fds, fd), Ok(retained));
        assert_eq!(fds.cwd, Some(ROOT));
        assert_eq!(ram.storage.preparations_used() as usize, limit);
        assert_eq!(
            ram.begin_binding(&mut fds),
            Err(proto_fs::TOO_MANY_OPEN_FILES)
        );
        for job in &jobs {
            assert_eq!(job.proof(&ram.storage, OWNER), Ok(file));
        }
        // ResolveCancel frees one real job and its sole charge before normal Refresh.
        if let Some(job) = jobs.pop() {
            job.release(&mut ram.storage);
            fds.resolvers[15] = 0;
        }
        let removed = if limit == 16 {
            charges.pop().unwrap()
        } else {
            charges.remove(0)
        };
        ram.storage.release_preparation(removed);
        audit.reset();
        ram.begin_binding(&mut fds).unwrap();
        assert_eq!(ram.storage.preparations_used() as usize, limit);
        admission = Admission::Vouched(fresh);
        admission
            .validate(
                fds.binding,
                BindingPurpose::Refresh,
                false,
                fresh.generation,
            )
            .unwrap();
        fds.binding = fds.binding.refreshed(&fresh).unwrap();
        ram.complete_binding(&mut fds, 0);
        assert_ne!(fds.binding.stamp(), stamp);
        assert!(!audit.cached(fresh.generation));
        for mut job in jobs {
            job.invalidate();
            assert_eq!(job.proof(&ram.storage, OWNER), Err(proto_fs::STALE_PROOF));
            job.release(&mut ram.storage);
        }
        for charge in charges {
            ram.storage.release_preparation(charge);
        }
        fds.resolvers.fill(0);
        assert_eq!(ram.storage.preparations_used(), 0);
        fds.binding = Binding::Cleanup;
        assert!(ram.release_step(&mut fds));
        assert_eq!(fds.cwd, None);
        assert!(ram.release_step(&mut fds));
        assert_eq!(ram.open_descriptions(), 0);
        assert!(!ram.release_step(&mut fds));
    }
}

#[test]
fn cleanup_audit_retries_unconfirmed_responses_and_rechecks_every_epoch() {
    use crate::authority::{Admission, AuditStep, CleanupAudit, NotaryReply};
    let old = who();
    let fresh = WhoReply {
        generation: 2,
        ..old
    };
    let denied = proto_wire::reply(proto_wire::Status::Unknown(proto_process::PERMISSION));
    assert!(matches!(
        NotaryReply::<{ proto_process::WHO_LEN }>::read(&denied, true),
        NotaryReply::Denied
    ));
    assert!(matches!(
        NotaryReply::<{ proto_process::WHO_LEN }>::read(&denied, false),
        NotaryReply::Retry
    ));
    let mut malformed = denied;
    malformed[4] = 1;
    assert!(matches!(
        NotaryReply::<{ proto_process::WHO_LEN }>::read(&malformed, true),
        NotaryReply::Retry
    ));
    assert!(matches!(
        NotaryReply::<{ proto_process::WHO_LEN }>::read(&denied[..4], true),
        NotaryReply::Retry
    ));
    assert!(matches!(
        NotaryReply::<{ proto_process::WHO_LEN }>::read(
            &proto_wire::reply(proto_wire::Status::BadSize),
            true
        ),
        NotaryReply::Retry
    ));
    assert!(matches!(
        NotaryReply::<{ proto_process::WHO_LEN }>::read(
            &proto_wire::reply(proto_wire::Status::Unknown(proto_fs::PERMISSION)),
            true
        ),
        NotaryReply::Retry
    ));
    let mut audit = CleanupAudit::default();
    let mut admission = Admission::Unvouched;
    audit.start(&mut admission, 2);
    admission = Admission::Wire([0; proto_process::WHO_LEN]);
    assert_eq!(
        audit.step(Binding::Active(old), &mut admission, 2),
        AuditStep::Retry
    );
    assert!(matches!(admission, Admission::Unvouched));
    assert!(!audit.cached(2));
    let mut wire = proto_wire::Writer::new();
    fresh.write(&mut wire).unwrap();
    let wire: [u8; proto_process::WHO_LEN] = wire.as_bytes().try_into().unwrap();
    for phase in 0..4 {
        audit.start(&mut admission, 2);
        admission = match phase {
            0 => Admission::Unvouched,
            1 => Admission::Wire(wire),
            2 => Admission::Vouched(fresh),
            _ => Admission::Validated(fresh),
        };
        assert_eq!(
            audit.step(
                Binding::Active(old),
                &mut admission,
                proto_process::GENERATION_DEAD | 2
            ),
            AuditStep::Denied
        );
        assert!(!audit.cached(2));
    }
    audit.start(&mut admission, 2);
    admission = Admission::Vouched(WhoReply {
        image: old.image + 1,
        ..fresh
    });
    assert_eq!(
        audit.step(Binding::Active(old), &mut admission, 2),
        AuditStep::Denied
    );
    audit.start(&mut admission, 2);
    admission = Admission::Vouched(fresh);
    assert_eq!(
        audit.step(Binding::Active(old), &mut admission, 2),
        AuditStep::Advance
    );
    assert_eq!(
        audit.step(Binding::Active(old), &mut admission, 3),
        AuditStep::Retry
    );
    assert!(matches!(admission, Admission::Unvouched));
    assert!(!audit.cached(2));
    admission = Admission::Vouched(WhoReply {
        generation: 3,
        ..fresh
    });
    assert_eq!(
        audit.step(Binding::Active(old), &mut admission, 3),
        AuditStep::Advance
    );
    assert_eq!(
        audit.step(Binding::Active(old), &mut admission, 3),
        AuditStep::Alive
    );
    assert!(audit.cached(3));
    assert_eq!(audit.synchronize(&mut admission, 4), AuditStep::Retry);
    assert!(!audit.cached(3));
    audit.reset();
    assert!(!audit.cached(4));
}

#[test]
fn retrying_binding_cursor_releases_dead_and_superseded_real_captures() {
    use crate::authority::{Admission, AuditStep, CleanupAudit, NotaryReply};
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let old = who();
    let file = create(&mut ram, ROOT, b"cursor", REG, 0o600);
    let mut sessions: [Fds; 4] = core::array::from_fn(|_| Fds {
        binding: Binding::Active(old),
        root: ROOT_ACCOUNT,
        ..Fds::default()
    });
    for session in &mut sessions[1..] {
        ram.open_token(session, file, proto_fs::READ_ONLY, OWNER)
            .unwrap();
        ram.set_cwd_token(session, ROOT).unwrap();
        ram.begin_binding(session).unwrap();
    }
    let mut cursor = crate::maintenance::Cursor {
        position: 1,
        remaining: 3,
    };
    let mut first = Admission::Unvouched;
    for _ in 0..32 {
        let index = cursor.position;
        let session = &mut sessions[index];
        let work = if index == 1 {
            // The exact production transport adapter preserves this real preparation.
            NotaryReply::<{ proto_process::WHO_LEN }>::Retry
                .admit(&mut first, Admission::Wire)
                .unwrap()
        } else if session.binding != Binding::Cleanup {
            let mut audit = CleanupAudit::default();
            let mut admission = Admission::Vouched(WhoReply {
                generation: 2,
                image: old.image + 1,
                ..old
            });
            audit.start(&mut admission, 2);
            admission = Admission::Vouched(WhoReply {
                generation: 2,
                image: old.image + 1,
                ..old
            });
            let generation = if index == 2 {
                proto_process::GENERATION_DEAD | 2
            } else {
                2
            };
            assert_eq!(
                audit.step(session.binding, &mut admission, generation),
                AuditStep::Denied
            );
            session.binding = Binding::Cleanup;
            true
        } else {
            ram.release_step(session)
        };
        cursor.complete(work, sessions.len());
    }
    assert!(sessions[1].binding_preparation.is_some());
    assert!(sessions[1].cwd.is_some());
    assert!(matches!(first, Admission::Unvouched));
    assert_eq!(ram.open_descriptions(), 1);
    assert_eq!(ram.storage.preparations_used(), 1);
    for session in &sessions[2..] {
        assert_eq!(session.binding, Binding::Cleanup);
        assert_eq!(session.binding_preparation, None);
        assert_eq!(session.cwd, None);
        assert_eq!(ram.description_token(session, 0), Err(proto_fs::BAD_FD));
    }
    ram.release(&mut sessions[1]);
    assert_eq!(ram.open_descriptions(), 0);
    assert_eq!(ram.storage.preparations_used(), 0);
}

#[test]
fn creation_binding_and_path_jobs_share_the_session_budget() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut fds = Fds {
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let mut charges = [0; 8];
    for (i, charge) in charges.iter_mut().enumerate() {
        *charge = ram.storage.charge_preparation(fds.root).unwrap();
        fds.resolvers[i] = i as u64 + 1;
    }
    let mut reservations = std::vec::Vec::new();
    for i in 0..7 {
        reservations.push(
            ram.reserve_create(&mut fds, ROOT, format!("held{i}").as_bytes(), REG)
                .unwrap(),
        );
    }
    ram.begin_binding(&mut fds).unwrap();
    assert_eq!(fds.preparation_count(), 16);
    assert!(!fds.preparation_available());
    assert!(matches!(
        ram.reserve_create(&mut fds, ROOT, b"overflow", REG),
        Err(proto_fs::TOO_MANY_OPEN_FILES)
    ));
    assert_eq!(ram.storage.preparations_used(), 16);
    ram.complete_binding(&mut fds, 0);
    ram.reserve_create(&mut fds, ROOT, b"replacement", REG)
        .unwrap();
    assert_eq!(
        ram.begin_binding(&mut fds),
        Err(proto_fs::TOO_MANY_OPEN_FILES)
    );
    for (i, charge) in charges.into_iter().enumerate() {
        ram.storage.release_preparation(charge);
        fds.resolvers[i] = 0;
    }
    while ram.release_step(&mut fds) {}
    assert_eq!(ram.storage.preparations_used(), 0);
    assert_eq!(fds.preparation_count(), 0);
    assert_eq!(ram.storage.node(ROOT).unwrap().pins.iter().sum::<u16>(), 0);
}

#[test]
fn paid_creation_transfers_at_full_global_and_root_budgets_once() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let other = Root {
        id: 301,
        generation: 1,
    };
    let mut charges = std::vec::Vec::new();
    for _ in 0..96 {
        charges.push(ram.storage.charge_preparation(ROOT_ACCOUNT).unwrap());
    }
    for _ in 0..32 {
        charges.push(ram.storage.charge_preparation(other).unwrap());
    }
    let mut paid = charges[0];
    let renewed = Root {
        generation: 2,
        ..ROOT_ACCOUNT
    };
    let usage = ram.storage.usage(ROOT_ACCOUNT);
    assert!(
        ram.storage
            .reserve_paid(
                ROOT_ACCOUNT,
                ROOT,
                b"bad/name",
                (REG, 0o600, 11, 22),
                &mut paid
            )
            .is_err()
    );
    assert_eq!(paid, charges[0]);
    assert_eq!(ram.storage.usage(ROOT_ACCOUNT), usage);
    assert_eq!(ram.storage.preparations_used(), 128);
    assert!(matches!(
        ram.storage
            .reserve_paid(renewed, ROOT, b"wrong", (REG, 0o600, 11, 22), &mut paid),
        Err(proto_fs::INVALID_ARGUMENT)
    ));
    assert_eq!(paid, charges[0]);
    let r = ram
        .storage
        .reserve_paid(
            ROOT_ACCOUNT,
            ROOT,
            b"transferred",
            (REG, 0o600, 11, 22),
            &mut paid,
        )
        .unwrap();
    assert_eq!(paid, crate::storage::NONE);
    assert_eq!(ram.storage.preparations_used(), 128);
    assert!(matches!(
        ram.storage.reserve_paid(
            ROOT_ACCOUNT,
            ROOT,
            b"duplicate",
            (REG, 0o600, 11, 22),
            &mut paid
        ),
        Err(proto_fs::INVALID_ARGUMENT)
    ));
    let token = ram.storage.commit_keep_charge(r).unwrap();
    assert_eq!(ram.storage.lookup(ROOT, b"transferred"), Ok(token));
    assert_eq!(ram.storage.preparations_used(), 128);
    assert!(ram.storage.commit_keep_charge(r).is_err());
    assert!(ram.storage.cancel(r).is_err());
    assert_eq!(ram.storage.preparations_used(), 128);
    ram.storage.release_preparation(r.charge());
    for charge in charges.into_iter().skip(1) {
        ram.storage.release_preparation(charge);
    }
    assert_eq!(ram.storage.preparations_used(), 0);
    // A retired reservation cannot cancel another generation at the reused place.
    let mut next = ram.storage.charge_preparation(ROOT_ACCOUNT).unwrap();
    let replacement = ram
        .storage
        .reserve_paid(
            ROOT_ACCOUNT,
            ROOT,
            b"replacement",
            (REG, 0o600, 11, 22),
            &mut next,
        )
        .unwrap();
    assert!(ram.storage.cancel(r).is_err());
    assert_eq!(ram.storage.preparations_used(), 1);
    ram.storage.cancel(replacement).unwrap();
    assert!(ram.storage.cancel(replacement).is_err());
    assert_eq!(ram.storage.preparations_used(), 0);
    assert_eq!(ram.storage.node(ROOT).unwrap().pins.iter().sum::<u16>(), 0);
}

#[test]
fn no_follow_open_still_resolves_a_link_with_a_trailing_slash() {
    use crate::resolve::Intent;
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let target = create(&mut ram, ROOT, b"target-dir", DIR, 0o755);
    let link = create(&mut ram, ROOT, b"dir-link", SYMLINK, 0o777);
    ram.storage
        .write(link, ROOT_ACCOUNT, 0, b"/target-dir")
        .unwrap();
    for (path, expected) in [
        (b"/dir-link/".as_slice(), target),
        (b"/dir-link".as_slice(), link),
    ] {
        let intent = Intent::Open {
            flags: proto_fs::NO_FOLLOW,
        };
        let mut resolver =
            Resolve::with_intent(&mut ram.storage, path, ROOT, OWNER, intent).unwrap();
        assert_eq!(
            intent_ready(&mut ram, &mut resolver, OWNER).unwrap().0,
            Progress::Found(expected)
        );
        assert_eq!(
            resolver
                .result_proof(&ram.storage, OWNER, intent)
                .unwrap()
                .target,
            Some(expected)
        );
        resolver.release(&mut ram.storage);
    }
    assert_eq!(ram.storage.node(ROOT).unwrap().pins.iter().sum::<u16>(), 0);
    assert_eq!(
        ram.storage.node(target).unwrap().pins.iter().sum::<u16>(),
        0
    );
    assert_eq!(ram.storage.node(link).unwrap().pins.iter().sum::<u16>(), 0);
}

#[test]
fn tentative_open_prepays_resources_without_exposing_a_descriptor() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut fds = Fds {
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let token = create(&mut ram, ROOT, b"prepaid", REG, 0o600);
    let before = ram.storage.usage(ROOT_ACCOUNT);
    let held = ram
        .prepare_open_token(&mut fds, token, proto_fs::READ_WRITE, OWNER, None)
        .unwrap();
    assert_eq!(ram.open_descriptions(), 1);
    assert_eq!(
        ram.storage.usage(ROOT_ACCOUNT).descriptions,
        before.descriptions + 1
    );
    assert_eq!(ram.numbers(&fds).count(), 0);
    assert_eq!(ram.description_token(&fds, held.fd), Err(proto_fs::BAD_FD));
    assert!(matches!(
        ram.clone_fds(&fds, &[held.fd]),
        Err(proto_fs::BAD_FD)
    ));
    assert_eq!(
        ram.read(&mut fds, held.fd, &mut [0; 1]),
        Err(proto_fs::BAD_FD)
    );
    assert_eq!(ram.write(&mut fds, held.fd, b"x"), Err(proto_fs::BAD_FD));
    assert_eq!(ram.close(&mut fds, held.fd), Err(proto_fs::BAD_FD));
    ram.cancel_open(&mut fds, held).unwrap();
    assert_eq!(ram.cancel_open(&mut fds, held), Err(proto_fs::BAD_FD));
    assert_eq!(ram.storage.usage(ROOT_ACCOUNT), before);
    let replacement = ram
        .prepare_open_token(&mut fds, token, proto_fs::READ_WRITE, OWNER, None)
        .unwrap();
    assert_eq!(replacement.fd, held.fd);
    assert_ne!(
        replacement.description.generation,
        held.description.generation
    );
    assert_eq!(ram.cancel_open(&mut fds, held), Err(proto_fs::BAD_FD));
    assert_eq!(ram.publish_open(&mut fds, replacement), Ok(replacement.fd));
    assert_eq!(
        ram.publish_open(&mut fds, replacement),
        Err(proto_fs::BAD_FD)
    );
    assert_eq!(
        ram.description_token(&fds, replacement.fd),
        Ok(replacement.description)
    );
    assert_eq!(ram.write(&mut fds, replacement.fd, b"live"), Ok(4));
    ram.close(&mut fds, replacement.fd).unwrap();
    assert_eq!(ram.open_descriptions(), 0);
    assert_eq!(ram.storage.node(token).unwrap().pins.iter().sum::<u16>(), 0);
}

#[test]
fn created_mode_zero_can_be_prepaid_and_session_cleanup_closes_it_once() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut fds = Fds {
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let reservation = ram
        .storage
        .reserve(
            ROOT_ACCOUNT,
            ROOT,
            b"mode-zero",
            (REG, 0, OWNER.uid, OWNER.gid),
        )
        .unwrap();
    assert!(matches!(
        ram.prepare_open_token(
            &mut fds,
            reservation.token,
            proto_fs::READ_WRITE,
            OWNER,
            None
        ),
        Err(proto_fs::ACCESS_DENIED)
    ));
    let held = ram
        .prepare_open_token(
            &mut fds,
            reservation.token,
            proto_fs::READ_WRITE | proto_fs::CREATE,
            OWNER,
            Some(reservation),
        )
        .unwrap();
    ram.storage.commit(reservation).unwrap();
    assert_eq!(ram.publish_open(&mut fds, held), Ok(held.fd));
    assert_eq!(ram.write(&mut fds, held.fd, b"created"), Ok(7));
    ram.close(&mut fds, held.fd).unwrap();
    let token = ram.storage.lookup(ROOT, b"mode-zero").unwrap();
    ram.storage
        .set_attributes(token, 0o600, OWNER.uid, OWNER.gid)
        .unwrap();
    ram.prepare_open_token(&mut fds, token, proto_fs::READ_WRITE, OWNER, None)
        .unwrap();
    assert!(ram.release_step(&mut fds));
    assert!(!ram.release_step(&mut fds));
    assert_eq!(ram.open_descriptions(), 0);
    assert_eq!(ram.storage.node(token).unwrap().pins.iter().sum::<u16>(), 0);
    assert_eq!(ram.storage.preparations_used(), 0);
}

#[test]
fn tentative_open_failure_and_full_cleanup_preserve_descriptor_accounting() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut fds = Fds {
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let token = create(&mut ram, ROOT, b"full-open", REG, 0o600);
    for _ in 0..crate::numbers::PLACES {
        ram.prepare_open_token(&mut fds, token, proto_fs::READ_WRITE, OWNER, None)
            .unwrap();
    }
    let before = ram.storage.usage(ROOT_ACCOUNT);
    assert_eq!(ram.numbers(&fds).count(), 0);
    assert_eq!(ram.open_descriptions(), crate::numbers::PLACES);
    assert!(matches!(
        ram.prepare_open_token(&mut fds, token, proto_fs::READ_WRITE, OWNER, None),
        Err(proto_fs::TOO_MANY_OPEN_FILES)
    ));
    assert_eq!(ram.storage.usage(ROOT_ACCOUNT), before);
    assert_eq!(ram.open_descriptions(), crate::numbers::PLACES);
    for _ in 0..crate::numbers::PLACES {
        assert!(ram.release_step(&mut fds));
    }
    assert!(!ram.release_step(&mut fds));
    assert_eq!(ram.open_descriptions(), 0);
    assert_eq!(ram.storage.usage(ROOT_ACCOUNT).descriptions, 0);
    assert_eq!(ram.storage.node(token).unwrap().pins.iter().sum::<u16>(), 0);
    assert!(matches!(
        ram.prepare_open_token(
            &mut fds,
            token,
            proto_fs::CREATE | proto_fs::EXCLUSIVE,
            OWNER,
            None
        ),
        Err(proto_fs::ALREADY_EXISTS)
    ));
    let motd = Token {
        slot: 3,
        generation: 1,
    };
    assert!(matches!(
        ram.prepare_open_token(&mut fds, motd, proto_fs::WRITE_ONLY, ADMIN, None),
        Err(proto_fs::READ_ONLY_FILESYSTEM)
    ));
    assert_eq!(ram.open_descriptions(), 0);
}

#[test]
fn creation_access_requires_a_fresh_exact_reservation_in_its_owner_root() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut fds = Fds {
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let r = ram
        .storage
        .reserve(
            ROOT_ACCOUNT,
            ROOT,
            b"provenance",
            (REG, 0o600, OWNER.uid, OWNER.gid),
        )
        .unwrap();
    let rival = crate::storage::tests_support::same_bucket(ROOT, b"provenance");
    let other = create(&mut ram, ROOT, &rival, REG, 0o600);
    let before = ram.storage.usage(ROOT_ACCOUNT);
    // A publication in the bucket of the name makes the old proof stale.
    assert!(matches!(
        ram.prepare_open_token(&mut fds, r.token, proto_fs::READ_WRITE, OWNER, Some(r)),
        Err(proto_fs::STALE_PROOF)
    ));
    assert_eq!(ram.storage.usage(ROOT_ACCOUNT), before);
    ram.storage.cancel(r).unwrap();
    while ram.storage.reclaim_step() {}
    let r = ram
        .storage
        .reserve(
            ROOT_ACCOUNT,
            ROOT,
            b"provenance",
            (REG, 0o600, OWNER.uid, OWNER.gid),
        )
        .unwrap();
    assert!(matches!(
        ram.prepare_open_token(&mut fds, other, proto_fs::READ_WRITE, OWNER, Some(r)),
        Err(proto_fs::PERMISSION)
    ));
    let mut foreign_root = Fds {
        root: Root {
            id: 301,
            generation: 1,
        },
        ..Fds::default()
    };
    assert!(matches!(
        ram.prepare_open_token(
            &mut foreign_root,
            r.token,
            proto_fs::READ_WRITE,
            OWNER,
            Some(r)
        ),
        Err(proto_fs::PERMISSION)
    ));
    let token = ram.storage.commit(r).unwrap();
    let fd = ram
        .open_token(&mut fds, token, proto_fs::READ_WRITE, OWNER)
        .unwrap();
    ram.storage
        .set_attributes(token, 0, OWNER.uid, OWNER.gid)
        .unwrap();
    ram.storage
        .unlink(ROOT, b"provenance", ROOT_ACCOUNT)
        .unwrap();
    assert_eq!(ram.storage.node(token).unwrap().links, 0);
    let before = ram.storage.usage(ROOT_ACCOUNT);
    assert!(matches!(
        ram.prepare_open_token(&mut fds, token, proto_fs::READ_WRITE, OWNER, Some(r)),
        Err(proto_fs::PERMISSION)
    ));
    assert_eq!(ram.storage.usage(ROOT_ACCOUNT), before);
    // The already authorized description remains usable after unlink and chmod.
    assert_eq!(ram.write(&mut fds, fd, b"kept"), Ok(4));
    ram.close(&mut fds, fd).unwrap();
    while ram.storage.reclaim_step() {}
    assert_eq!(ram.open_descriptions(), 0);
    assert_eq!(ram.storage.preparations_used(), 0);
}

#[test]
fn append_uses_current_eof_and_positioned_write_preserves_flags_and_offset() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut fds = Fds {
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let token = create(&mut ram, ROOT, b"append", REG, 0o600);
    let a = ram
        .prepare_open_token(
            &mut fds,
            token,
            proto_fs::READ_WRITE | proto_fs::APPEND,
            OWNER,
            None,
        )
        .unwrap();
    let a = ram.publish_open(&mut fds, a).unwrap();
    let b = ram
        .prepare_open_token(
            &mut fds,
            token,
            proto_fs::READ_WRITE | proto_fs::APPEND,
            OWNER,
            None,
        )
        .unwrap();
    let b = ram.publish_open(&mut fds, b).unwrap();
    let mut child = ram.clone_fds(&fds, &[a]).unwrap();
    ram.write(&mut fds, a, b"first").unwrap();
    ram.write(&mut fds, b, b"second").unwrap();
    assert_eq!(
        ram.pwrite(&mut fds, a, 0, b"F", proto_fs::Timestamp::legacy_ns(10)),
        Ok(1)
    );
    assert_eq!(
        ram.seek_from(&mut fds, a, 0, proto_fs::SeekFrom::Current),
        Ok(5)
    );
    assert_eq!(ram.write(&mut child, a, b"third"), Ok(5));
    assert_eq!(
        ram.seek_from(&mut fds, a, 0, proto_fs::SeekFrom::Current),
        Ok(16)
    );
    assert_eq!(
        ram.seek_from(&mut fds, b, 0, proto_fs::SeekFrom::Current),
        Ok(11)
    );
    let mut bytes = [0; 16];
    assert_eq!(ram.storage.read(token, 0, &mut bytes), Ok(16));
    assert_eq!(&bytes, b"Firstsecondthird");
    assert_eq!(ram.write(&mut fds, b, b""), Ok(0));
    assert_eq!(
        ram.seek_from(&mut fds, b, 0, proto_fs::SeekFrom::Current),
        Ok(11)
    );
    // Created regular storage uses the full bound; the old fixed scratch profile is separate.
    assert_eq!(
        ram.pwrite(
            &mut fds,
            b,
            4096,
            b"sparse",
            proto_fs::Timestamp::legacy_ns(20)
        ),
        Ok(6)
    );
    assert_eq!(
        ram.seek_from(&mut fds, b, 0, proto_fs::SeekFrom::Current),
        Ok(11)
    );
    assert_eq!(ram.write(&mut fds, b, b"tail"), Ok(4));
    assert_eq!(ram.storage.node(token).unwrap().length, 4106);
    ram.release(&mut child);
    ram.release(&mut fds);
    assert_eq!(ram.open_descriptions(), 0);
    assert_eq!(ram.storage.node(token).unwrap().pins.iter().sum::<u16>(), 0);
}

#[test]
fn created_regular_io_updates_times_only_after_successful_nonempty_transfer() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut fds = Fds {
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let token = create(&mut ram, ROOT, b"io-times", REG, 0o600);
    let held = ram
        .prepare_open_token(&mut fds, token, proto_fs::READ_WRITE, OWNER, None)
        .unwrap();
    let fd = ram.publish_open(&mut fds, held).unwrap();
    let initial = ram.storage.node(token).unwrap().times;
    assert_eq!(
        ram.write_at(&mut fds, fd, b"abc", proto_fs::Timestamp::legacy_ns(10)),
        Ok(3)
    );
    assert_eq!(
        ram.storage.node(token).unwrap().times,
        [
            initial[0],
            proto_fs::Timestamp::legacy_ns(10),
            proto_fs::Timestamp::legacy_ns(10)
        ]
    );
    assert_eq!(
        ram.pwrite(&mut fds, fd, 1, b"B", proto_fs::Timestamp::legacy_ns(20)),
        Ok(1)
    );
    assert_eq!(
        ram.storage.node(token).unwrap().times,
        [
            initial[0],
            proto_fs::Timestamp::legacy_ns(20),
            proto_fs::Timestamp::legacy_ns(20)
        ]
    );
    assert_eq!(
        ram.write_at(&mut fds, fd, b"", proto_fs::Timestamp::legacy_ns(30)),
        Ok(0)
    );
    assert_eq!(
        ram.pwrite(&mut fds, fd, 0, b"", proto_fs::Timestamp::legacy_ns(31)),
        Ok(0)
    );
    assert_eq!(
        ram.pwrite(
            &mut fds,
            fd,
            u64::MAX,
            b"x",
            proto_fs::Timestamp::legacy_ns(32)
        ),
        Err(proto_fs::INVALID_ARGUMENT)
    );
    assert_eq!(
        ram.pwrite(
            &mut fds,
            fd,
            (crate::storage::FILE_PAGES * crate::storage::PAGE) as u64,
            b"x",
            proto_fs::Timestamp::legacy_ns(33)
        ),
        Err(proto_fs::FILE_TOO_LARGE)
    );
    assert_eq!(
        ram.storage.node(token).unwrap().times,
        [
            initial[0],
            proto_fs::Timestamp::legacy_ns(20),
            proto_fs::Timestamp::legacy_ns(20)
        ]
    );
    ram.seek_from(&mut fds, fd, 0, proto_fs::SeekFrom::Start)
        .unwrap();
    let mut out = [0; 3];
    assert_eq!(
        ram.read_at(&mut fds, fd, &mut out, proto_fs::Timestamp::legacy_ns(40)),
        Ok(3)
    );
    assert_eq!(&out, b"aBc");
    assert_eq!(
        ram.storage.node(token).unwrap().times,
        [
            proto_fs::Timestamp::legacy_ns(40),
            proto_fs::Timestamp::legacy_ns(20),
            proto_fs::Timestamp::legacy_ns(20)
        ]
    );
    assert_eq!(
        ram.pread(&fds, fd, 0, &mut out, proto_fs::Timestamp::legacy_ns(50)),
        Ok(3)
    );
    assert_eq!(
        ram.seek_from(&mut fds, fd, 0, proto_fs::SeekFrom::Current),
        Ok(3)
    );
    assert_eq!(
        ram.storage.node(token).unwrap().times,
        [
            proto_fs::Timestamp::legacy_ns(50),
            proto_fs::Timestamp::legacy_ns(20),
            proto_fs::Timestamp::legacy_ns(20)
        ]
    );
    assert_eq!(
        ram.read_at(&mut fds, fd, &mut [], proto_fs::Timestamp::legacy_ns(60)),
        Ok(0)
    );
    assert_eq!(
        ram.pread(&fds, fd, 0, &mut [], proto_fs::Timestamp::legacy_ns(61)),
        Ok(0)
    );
    assert_eq!(
        ram.storage.node(token).unwrap().times,
        [
            proto_fs::Timestamp::legacy_ns(50),
            proto_fs::Timestamp::legacy_ns(20),
            proto_fs::Timestamp::legacy_ns(20)
        ]
    );
    ram.release(&mut fds);
    assert_eq!(ram.open_descriptions(), 0);
}

#[test]
fn original_open_args_survive_real_link_expansion_and_namespace_restart() {
    use crate::resolve::Intent;
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let target = create(&mut ram, ROOT, b"destination", REG, 0o600);
    let link = create(&mut ram, ROOT, b"source", SYMLINK, 0o777);
    ram.storage
        .write(link, ROOT_ACCOUNT, 0, b"/destination")
        .unwrap();
    let intent = Intent::Open {
        flags: proto_fs::READ_WRITE,
    };
    let mut resolver =
        Resolve::with_intent(&mut ram.storage, b"/source", ROOT, OWNER, intent).unwrap();
    assert_eq!(
        intent_ready(&mut ram, &mut resolver, OWNER).unwrap().0,
        Progress::Found(target)
    );
    assert_eq!(resolver.original_path(), b"/source");
    // A directory moved: the walk starts again.
    ram.storage.state.epoch += 1;
    assert_eq!(resolver.step(&mut ram.storage, OWNER), Ok(Progress::More));
    assert_eq!(
        intent_ready(&mut ram, &mut resolver, OWNER).unwrap().0,
        Progress::Found(target)
    );
    assert_eq!(resolver.original_path(), b"/source");
    resolver.release(&mut ram.storage);
    assert_eq!(
        ram.storage.node(ROOT).unwrap().pins,
        [0; crate::storage::PIN_KINDS]
    );
    assert_eq!(
        ram.storage.node(target).unwrap().pins,
        [0; crate::storage::PIN_KINDS]
    );
}

#[test]
fn finished_open_receipt_preserves_exact_reference_across_close_reuse_and_clone() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut owner = Fds {
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let inode = create(&mut ram, ROOT, b"receipt-old", REG, 0o600);
    let replacement = create(&mut ram, ROOT, b"receipt-new", REG, 0o600);
    let key = proto_fs::OpenKey {
        slot: 7,
        generation: 1,
    };
    let held = ram
        .prepare_open_token(&mut owner, inode, proto_fs::READ_WRITE, OWNER, None)
        .unwrap();
    assert_eq!(ram.finished_open(&owner, key), Err(proto_fs::OPEN_RETIRED));
    assert!(ram.numbers(&owner).next().is_none());
    assert_eq!(ram.finish_open(&mut owner, key, held), Ok(held));
    assert_eq!(ram.finish_open(&mut owner, key, held), Ok(held));
    assert_eq!(ram.finished_open(&owner, key), Ok(held));
    assert_eq!(
        ram.write_at(
            &mut owner,
            held.fd,
            b"old",
            proto_fs::Timestamp::legacy_ns(10)
        ),
        Ok(3)
    );
    let mut child = ram.clone_fds(&owner, &[held.fd]).unwrap();
    assert_eq!(ram.finished_open(&child, key), Err(proto_fs::OPEN_RETIRED));
    ram.cancel_finished_open(&mut child, key).unwrap();
    ram.close(&mut owner, held.fd).unwrap();
    assert_eq!(ram.finished_open(&owner, key), Err(proto_fs::OPEN_RETIRED));
    assert_eq!(
        ram.finish_open(&mut owner, key, held),
        Err(proto_fs::OPEN_RETIRED)
    );
    let next = ram
        .prepare_open_token(&mut owner, replacement, proto_fs::READ_WRITE, OWNER, None)
        .unwrap();
    assert_eq!(next.fd, held.fd);
    assert_ne!(next.description, held.description);
    ram.cancel_finished_open(&mut owner, key).unwrap();
    assert_eq!(ram.validate_tentative(&owner, next), Ok(replacement));
    let next_key = proto_fs::OpenKey {
        slot: key.slot,
        generation: 2,
    };
    assert_eq!(ram.finish_open(&mut owner, next_key, next), Ok(next));
    ram.cancel_finished_open(&mut owner, key).unwrap();
    assert_eq!(
        ram.write_at(
            &mut owner,
            next.fd,
            b"new",
            proto_fs::Timestamp::legacy_ns(20)
        ),
        Ok(3)
    );
    assert_eq!(ram.finished_open(&owner, key), Err(proto_fs::OPEN_RETIRED));
    assert_eq!(ram.finished_open(&owner, next_key), Ok(next));
    ram.seek_from(&mut child, held.fd, 0, proto_fs::SeekFrom::Start)
        .unwrap();
    let mut bytes = [0; 3];
    assert_eq!(
        ram.read_at(
            &mut child,
            held.fd,
            &mut bytes,
            proto_fs::Timestamp::legacy_ns(30)
        ),
        Ok(3)
    );
    assert_eq!(&bytes, b"old");
    ram.cancel_finished_open(&mut owner, next_key).unwrap();
    ram.cancel_finished_open(&mut owner, next_key).unwrap();
    assert_eq!(
        ram.finished_open(&owner, next_key),
        Err(proto_fs::OPEN_RETIRED)
    );
    ram.release(&mut child);
    ram.release(&mut owner);
    assert_eq!(ram.open_descriptions(), 0);
    assert_eq!(
        ram.storage.node(inode).unwrap().pins,
        [0; crate::storage::PIN_KINDS]
    );
    assert_eq!(
        ram.storage.node(replacement).unwrap().pins,
        [0; crate::storage::PIN_KINDS]
    );
}

#[test]
fn finished_open_handoff_succeeds_with_full_description_and_session_tables() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut sessions = core::array::from_fn::<Fds, 4, _>(|_| Fds::default());
    for (n, fds) in sessions.iter_mut().enumerate() {
        fds.root = Root {
            id: 301 + n as u64,
            generation: 1,
        };
        for slot in 0..32 {
            let held = ram
                .prepare_open_token(
                    fds,
                    crate::storage::Token {
                        slot: 3,
                        generation: 1,
                    },
                    proto_fs::READ_ONLY,
                    ADMIN,
                    None,
                )
                .unwrap();
            let key = proto_fs::OpenKey {
                slot,
                generation: 1,
            };
            assert_eq!(ram.finish_open(fds, key, held), Ok(held));
            assert_eq!(ram.finished_open(fds, key), Ok(held));
        }
    }
    assert_eq!(ram.open_descriptions(), 128);
    for fds in &mut sessions {
        assert_eq!(ram.numbers(fds).count(), 32);
        for slot in 0..32 {
            let key = proto_fs::OpenKey {
                slot,
                generation: 1,
            };
            let held = ram.finished_open(fds, key).unwrap();
            assert_eq!(ram.finish_open(fds, key, held), Ok(held));
        }
        ram.release(fds);
    }
    assert_eq!(ram.open_descriptions(), 0);
}

#[test]
fn finished_receipt_cannot_cancel_a_reallocated_description_in_the_same_slot() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let mut fds = Fds {
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let inode = create(&mut ram, ROOT, b"receipt-generation", REG, 0o600);
    let key = proto_fs::OpenKey {
        slot: 31,
        generation: u64::MAX,
    };
    let held = ram
        .prepare_open_token(&mut fds, inode, proto_fs::READ_WRITE, OWNER, None)
        .unwrap();
    ram.finish_open(&mut fds, key, held).unwrap();
    ram.close(&mut fds, held.fd).unwrap();
    let fresh = ram
        .open_token(&mut fds, inode, proto_fs::READ_WRITE, OWNER)
        .unwrap();
    let actual = ram.description_token(&fds, fresh).unwrap();
    assert_eq!(fresh, held.fd);
    assert_eq!(actual.slot, held.description.slot);
    assert_ne!(actual.generation, held.description.generation);
    assert_eq!(ram.finished_open(&fds, key), Err(proto_fs::OPEN_RETIRED));
    ram.cancel_finished_open(&mut fds, key).unwrap();
    assert_eq!(
        ram.write_at(&mut fds, fresh, b"live", proto_fs::Timestamp::legacy_ns(12)),
        Ok(4)
    );
    assert_eq!(ram.finished_open(&fds, key), Err(proto_fs::OPEN_RETIRED));
    ram.release(&mut fds);
    assert_eq!(ram.open_descriptions(), 0);
}

#[test]
fn clone_count_rejects_missing_or_invalid_count_before_admission() {
    for bytes in [b"".as_slice(), &[0], &[0, 0], &[0, 0, 0]] {
        assert_eq!(
            crate::clone_count(&mut proto_wire::Reader::new(bytes), 0),
            Err(proto_wire::BAD_SIZE)
        );
    }
    for count in [0u32, 32, 33] {
        let bytes = count.to_le_bytes();
        let expected = if count <= 32 {
            Ok(count as usize)
        } else {
            Err(proto_wire::BAD_SIZE)
        };
        assert_eq!(
            crate::clone_count(&mut proto_wire::Reader::new(&bytes), 0),
            expected
        );
        assert_eq!(
            crate::clone_count(&mut proto_wire::Reader::new(&bytes), 1),
            Err(proto_wire::BAD_SIZE)
        );
    }
}

#[test]
fn clone_into_rejects_last_fd_and_cwd_failure_without_reference_changes() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let inode = create(&mut ram, ROOT, b"clone-into", REG, 0o600);
    let directory = create(&mut ram, ROOT, b"clone-cwd", DIR, 0o700);
    let mut source = Fds {
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let fd = ram
        .open_token(&mut source, inode, proto_fs::READ_WRITE, OWNER)
        .unwrap();
    ram.set_cwd_token(&mut source, directory).unwrap();
    let held = ram.capture_description(&source, fd).unwrap().0;
    let refs = ram.descriptions[held.description.slot as usize]
        .as_ref()
        .unwrap()
        .refs;
    let usage = ram.storage.usage(ROOT_ACCOUNT);
    let pins = ram.storage.node(directory).unwrap().pins;
    let mut out = Fds::default();
    assert_eq!(
        ram.clone_fds_into(&source, &[fd, 35], &mut out),
        Err(proto_fs::BAD_FD)
    );
    assert!(out.fresh_clone_destination());
    ram.release(&mut out);
    assert_eq!(
        ram.descriptions[held.description.slot as usize]
            .as_ref()
            .unwrap()
            .refs,
        refs
    );
    assert_eq!(ram.storage.usage(ROOT_ACCOUNT), usage);
    assert_eq!(ram.storage.node(directory).unwrap().pins, pins);
    ram.storage.node_mut(directory).unwrap().pins[Pin::Cwd as usize] = u16::MAX;
    assert_eq!(
        ram.clone_fds_into(&source, &[fd], &mut out),
        Err(proto_fs::NO_SPACE)
    );
    assert!(out.fresh_clone_destination());
    ram.release(&mut out);
    assert_eq!(
        ram.descriptions[held.description.slot as usize]
            .as_ref()
            .unwrap()
            .refs,
        refs
    );
    assert_eq!(
        ram.storage.node(directory).unwrap().pins[Pin::Cwd as usize],
        u16::MAX
    );
    ram.storage.node_mut(directory).unwrap().pins = pins;
    ram.release(&mut source);
    assert_eq!(ram.open_descriptions(), 0);
    assert_eq!(
        ram.storage.node(directory).unwrap().pins,
        [0; crate::storage::PIN_KINDS]
    );
}

#[test]
fn clone_into_deduplicates_numeric_fds_and_retains_distinct_alias_slots() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let inode = create(&mut ram, ROOT, b"clone-alias", REG, 0o600);
    let mut source = Fds {
        root: ROOT_ACCOUNT,
        ..Fds::default()
    };
    let fd = ram
        .open_token(&mut source, inode, proto_fs::READ_WRITE, OWNER)
        .unwrap();
    let held = ram.capture_description(&source, fd).unwrap().0;
    // The live session model gives a second numeric slot the same description.
    let index = ram.wides.get(&source).at(0).unwrap();
    ram.wides.get_mut(&source).bind(1, index);
    ram.descriptions[held.description.slot as usize]
        .as_mut()
        .unwrap()
        .refs += 1;
    ram.publish_descriptor(&mut source, 1);
    let mut out = Fds::default();
    ram.clone_fds_into(&source, &[fd, fd, 4, 4], &mut out)
        .unwrap();
    assert_eq!(ram.numbers(&out).count(), 2);
    assert_eq!(out.root, source.root);
    assert_eq!(
        ram.descriptions[held.description.slot as usize]
            .as_ref()
            .unwrap()
            .refs,
        4
    );
    assert_eq!(ram.write(&mut out, 4, b"alias"), Ok(5));
    assert_eq!(
        ram.seek_from(&mut source, fd, 0, proto_fs::SeekFrom::Current),
        Ok(5)
    );
    ram.release(&mut out);
    assert_eq!(
        ram.descriptions[held.description.slot as usize]
            .as_ref()
            .unwrap()
            .refs,
        2
    );
    ram.release(&mut source);
    assert_eq!(ram.open_descriptions(), 0);
    assert_eq!(
        ram.storage.node(inode).unwrap().pins,
        [0; crate::storage::PIN_KINDS]
    );
}

#[test]
fn clone_into_requires_fresh_destination_including_operation_tombstones() {
    let mut ram = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let source = Fds::default();
    let mut destinations = core::array::from_fn::<Fds, 9, _>(|_| Fds::default());
    destinations[0].open_watermarks[31] = 1;
    // A tombstone of an earlier operation lives in the tables of numbers and receipts, which
    // a fresh destination has not got.
    for out in &mut destinations[1..3] {
        ram.wides.acquire(out).unwrap();
    }
    let mut receipt = crate::OpenReceipt::EMPTY;
    receipt.key.generation = 1;
    ram.wides.get_mut(&destinations[1]).set_receipt(31, receipt);
    receipt.description.slot = 1;
    ram.wides.get_mut(&destinations[2]).set_receipt(31, receipt);
    destinations[3].binding = Binding::Boot;
    destinations[4].root = ROOT_ACCOUNT;
    destinations[5].binding_outcome = Some(0);
    destinations[6].claimed = true;
    destinations[7].resolvers[15] = 1;
    destinations[8].authority_index = 0;
    for out in &mut destinations {
        assert_eq!(
            ram.clone_fds_into(&source, &[], out),
            Err(proto_fs::INVALID_ARGUMENT)
        );
        assert!(!out.fresh_clone_destination());
    }
    assert_eq!(destinations[0].open_watermarks[31], 1);
    assert_eq!(
        ram.wides.get(&destinations[1]).receipt(31).key.generation,
        1
    );
    assert_eq!(
        ram.wides.get(&destinations[2]).receipt(31).description.slot,
        1
    );
    assert_eq!(ram.open_descriptions(), 0);
}

/// A directory with a file, and `count` names of the root made after them:
/// with one bucket, the file is the last of the chain.
fn long_chain(r: &mut Ram<'_>, count: usize) -> (Token, Token) {
    let directory = create(r, ROOT, b"chain", DIR, 0o700);
    let tail = create(r, directory, b"tail", REG, 0o644);
    for i in 0..count {
        create(r, ROOT, format!("n{i}").as_bytes(), REG, 0o644);
    }
    (directory, tail)
}

/// Steps until the walk looks for a name of `directory` and has passed the first eight of its chain.
fn walk_into(r: &mut Ram<'_>, job: &mut Resolve, directory: Token) {
    for _ in 0..100 {
        if job.looking_in(directory) {
            assert_eq!(job.step(&mut r.storage, OWNER), Ok(Progress::More));
            return;
        }
        assert_eq!(job.step(&mut r.storage, OWNER), Ok(Progress::More));
    }
    panic!("the walk does not reach the directory");
}

#[test]
fn a_name_removed_ahead_of_the_walk_in_its_chain_does_not_lose_the_name_behind() {
    let _one = OneBucket::new();
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let (directory, tail) = long_chain(&mut r, 30);
    let mut job = Resolve::new(&mut r.storage, b"/chain/tail", ROOT, OWNER, true).unwrap();
    // The walk is in the chain of "tail", behind names of the root.
    walk_into(&mut r, &mut job, directory);
    // The names at the front of the chain go away: the place of the walk in it is gone.
    for i in 0..30 {
        r.storage
            .unlink(ROOT, format!("n{i}").as_bytes(), ROOT_ACCOUNT)
            .unwrap();
    }
    assert_eq!(finish(&mut r, &mut job, OWNER), Ok(tail));
    assert_eq!(job.restarts, 0, "only the component is looked up again");
    job.release(&mut r.storage);
}

#[test]
fn a_mode_change_of_the_directory_in_the_middle_of_a_chain_checks_search_permission_again() {
    let _one = OneBucket::new();
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let (directory, _tail) = long_chain(&mut r, 30);
    let mut job = Resolve::new(&mut r.storage, b"/chain/tail", ROOT, OWNER, true).unwrap();
    walk_into(&mut r, &mut job, directory);
    r.storage.set_attributes(directory, 0o600, 11, 22).unwrap();
    assert_eq!(
        finish(&mut r, &mut job, OWNER),
        Err(proto_fs::ACCESS_DENIED)
    );
    job.release(&mut r.storage);
}

#[test]
fn a_file_change_and_a_name_in_another_directory_leave_a_walk_and_its_proof_as_they_are() {
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let one = create(&mut r, ROOT, b"one", DIR, 0o755);
    let other = create(&mut r, ROOT, b"other", DIR, 0o755);
    let file = create(&mut r, one, b"file", REG, 0o644);
    let stranger = create(&mut r, other, b"stranger", REG, 0o644);
    let intent = crate::resolve::Intent::Namespace {
        path: crate::namespace::NamespacePath::Victim,
    };
    let mut job = Resolve::with_intent(&mut r.storage, b"/one/file", ROOT, OWNER, intent).unwrap();
    assert_eq!(job.step(&mut r.storage, OWNER), Ok(Progress::More));
    // Mode, owner and size of a file, a new name and a gone name elsewhere.
    r.storage.set_attributes(stranger, 0o600, 5, 5).unwrap();
    r.storage.write(stranger, ROOT_ACCOUNT, 0, b"data").unwrap();
    create(&mut r, other, b"another", REG, 0o644);
    r.storage.unlink(other, b"another", ROOT_ACCOUNT).unwrap();
    assert_eq!(finish(&mut r, &mut job, OWNER), Ok(file));
    assert!(job.result_proof(&r.storage, OWNER, intent).is_ok());
    create(&mut r, other, b"later", REG, 0o644);
    assert!(
        job.namespace_proof(&r.storage, OWNER, crate::namespace::NamespacePath::Victim)
            .is_ok()
    );
    assert_eq!(job.restarts, 0);
    job.release(&mut r.storage);
}

#[test]
fn a_path_of_32_links_of_255_components_takes_a_step_for_each_component_and_link() {
    // The worst path of the plan: thirty-two links, each of 255 components
    // ("." is a component) and the name of the next link. Without the index
    // each name of the walk cost 193 steps in a full table; now it is one.
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let count = 32;
    let dots = "./".repeat(254);
    for i in 0..count {
        let link = create(&mut r, ROOT, format!("l{i}").as_bytes(), SYMLINK, 0o777);
        let target = if i + 1 < count {
            format!("{dots}l{}", i + 1)
        } else {
            format!("{dots}end")
        };
        r.storage
            .write(link, ROOT_ACCOUNT, 0, target.as_bytes())
            .unwrap();
    }
    let end = create(&mut r, ROOT, b"end", REG, 0o644);
    let mut job = Resolve::new(&mut r.storage, b"/l0", ROOT, OWNER, true).unwrap();
    let mut steps = 0;
    let found = loop {
        steps += 1;
        assert!(steps < 20_000, "the walk does not end");
        if let Progress::Found(token) = job.step(&mut r.storage, OWNER).unwrap() {
            break token;
        }
    };
    assert_eq!(found, end);
    assert_eq!(job.restarts, 0);
    std::eprintln!("T4 path of 32 links of 255 components: {steps} steps");
    // 255 components and a link for each of the 32 links, and the name of the first.
    assert!(steps <= 8_500, "{steps} steps");
    assert!(steps >= 8_000, "{steps} steps: the dots are components");
    job.release(&mut r.storage);
}

#[test]
fn foreign_bucket_churn_keeps_a_twenty_name_chain_cursor() {
    let _one = OneBucket::new();
    let mut ram = Ram::new(proto_fs::Timestamp::ZERO);
    let (directory, tail) = long_chain(&mut ram, 20);
    let mut job = Resolve::new(&mut ram.storage, b"/chain/tail", ROOT, OWNER, true).unwrap();
    walk_into(&mut ram, &mut job, directory);
    let mut finished = false;
    for _ in 0..3 {
        create(&mut ram, ROOT, b"foreign", REG, 0o644);
        ram.storage.unlink(ROOT, b"foreign", ROOT_ACCOUNT).unwrap();
        match job.step(&mut ram.storage, OWNER).unwrap() {
            Progress::Found(token) => {
                assert_eq!(token, tail);
                finished = true;
                break;
            }
            Progress::More => {}
            _ => panic!("existing tail"),
        }
    }
    assert!(
        finished,
        "the retained chain must finish without another head walk"
    );
    assert_eq!(job.restarts, 0);
    ram.storage.check_name_index();
    job.release(&mut ram.storage);
}

#[test]
fn foreign_bucket_changes_keep_missing_proofs_and_reservations() {
    let _one = OneBucket::new();
    let mut ram = Ram::new(proto_fs::Timestamp::ZERO);
    let dir = create(&mut ram, ROOT, b"dir", DIR, 0o755);
    let other = create(&mut ram, ROOT, b"other", DIR, 0o755);
    let intent = crate::resolve::Intent::DirectoryCreate;
    let mut job = Resolve::with_intent(&mut ram.storage, b"/dir/new", ROOT, OWNER, intent).unwrap();
    assert_eq!(
        intent_ready(&mut ram, &mut job, OWNER).unwrap().0,
        Progress::Missing(dir)
    );
    let pending = ram
        .storage
        .reserve(ROOT_ACCOUNT, dir, b"new", (DIR, 0o755, 11, 22))
        .unwrap();
    create(&mut ram, other, b"foreign", REG, 0o644);
    assert_eq!(
        job.step(&mut ram.storage, OWNER),
        Ok(Progress::Missing(dir))
    );
    assert!(job.result_proof(&ram.storage, OWNER, intent).is_ok());
    assert!(ram.storage.reserved_token(pending, ROOT_ACCOUNT).is_ok());
    assert_eq!(ram.storage.commit(pending), Ok(pending.token));
    ram.storage.check_name_index();
    job.release(&mut ram.storage);
}

/// The path and the links of a redirect.
type Redirected = (std::vec::Vec<u8>, u32);

/// Walks `path` to its end and returns what the walk ended with.
fn walk_to_end(r: &mut Ram<'_>, path: &[u8]) -> (Result<Token, u32>, Option<Redirected>) {
    let mut job = Resolve::new(&mut r.storage, path, ROOT, OWNER, true).unwrap();
    let result = finish(r, &mut job, OWNER);
    let target = job.redirect().map(|(path, links)| (path.to_vec(), links));
    job.release(&mut r.storage);
    (result, target)
}

fn mounted() -> Ram<'static> {
    let r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    assert!(r.storage.state.set_mount(proto_fs::DATA_MOUNT));
    r
}

#[test]
fn a_link_onto_the_mount_point_redirects_with_the_rest_of_the_path() {
    let mut r = mounted();
    let tmp = create(&mut r, ROOT, b"area", DIR, 0o755);
    let absolute = create(&mut r, tmp, b"d", SYMLINK, 0o777);
    r.storage
        .write(absolute, ROOT_ACCOUNT, 0, b"/data")
        .unwrap();
    let relative = create(&mut r, tmp, b"r", SYMLINK, 0o777);
    r.storage
        .write(relative, ROOT_ACCOUNT, 0, b"../data/sub")
        .unwrap();
    for (path, want, links) in [
        (&b"/area/d"[..], &b"/data"[..], 1),
        (b"/area/d/a/b", b"/data/a/b", 1),
        (b"/area/d/", b"/data/", 1),
        (b"/area/r/file", b"/data/sub/file", 1),
        (b"/area/../data/x", b"/data/x", 0),
        (b"/data", b"/data", 0),
    ] {
        let (result, target) = walk_to_end(&mut r, path);
        assert_eq!(result, Err(proto_fs::REDIRECT), "{path:?}");
        assert_eq!(target, Some((want.to_vec(), links)), "{path:?}");
    }
    // The walk that has redirected redirects again on a repeat of the step.
    let mut job = Resolve::new(&mut r.storage, b"/area/d/x", ROOT, OWNER, true).unwrap();
    assert_eq!(finish(&mut r, &mut job, OWNER), Err(proto_fs::REDIRECT));
    assert_eq!(job.step(&mut r.storage, OWNER), Err(proto_fs::REDIRECT));
    job.release(&mut r.storage);
}

#[test]
fn without_a_mount_nothing_redirects() {
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let plain = create(&mut r, ROOT, b"data", DIR, 0o755);
    assert_eq!(walk_to_end(&mut r, b"/data"), (Ok(plain), None));
    assert_eq!(
        walk_to_end(&mut r, b"/data/x"),
        (Err(proto_fs::NO_ENTRY), None)
    );
}

#[test]
fn the_mount_name_of_the_root_redirects_with_or_without_a_directory_and_no_other_name_does() {
    let mut r = mounted();
    let area = create(&mut r, ROOT, b"area", DIR, 0o755);
    let inner = create(&mut r, area, b"data", DIR, 0o755);
    let file = create(&mut r, ROOT, b"data2", REG, 0o644);
    assert_eq!(walk_to_end(&mut r, b"/area/data").0, Ok(inner));
    assert_eq!(walk_to_end(&mut r, b"/data2").0, Ok(file));
    // The tree has no directory data: the name is the volume's all the same.
    let (result, target) = walk_to_end(&mut r, b"/data/x");
    assert_eq!(result, Err(proto_fs::REDIRECT));
    assert_eq!(target, Some((b"/data/x".to_vec(), 0)));
    create(&mut r, ROOT, b"data", DIR, 0o755);
    assert_eq!(
        walk_to_end(&mut r, b"/data").1,
        Some((b"/data".to_vec(), 0))
    );
}

#[test]
fn the_mount_name_is_one_component() {
    let r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    for bad in [&b""[..], b"a/b", b"..", b".", b"a\0b", &[b'x'; 25]] {
        assert!(!r.storage.state.set_mount(bad), "{bad:?}");
    }
    assert!(r.storage.state.set_mount(b"vol"));
    assert_eq!(r.storage.state.mount(), Some(&b"vol"[..]));
}

/// The walk of `path` with `intent` as a session of a POSIX process makes it in a layered image
/// (`guarded`) or as the boot profile does: the progress, or the code that refused it.
fn guarded_walk(
    r: &mut Ram<'_>,
    path: &[u8],
    intent: crate::resolve::Intent,
    guarded: bool,
    metadata_writes: bool,
) -> Result<Progress, u32> {
    let mut resolver = Resolve::with_intent(&mut r.storage, path, ROOT, ADMIN, intent)?;
    if guarded {
        resolver.guard_layered(metadata_writes);
    }
    let result = intent_ready(r, &mut resolver, ADMIN).map(|(progress, _)| progress);
    resolver.release(&mut r.storage);
    result
}

/// A layered root: a walk of a POSIX session that would write a name outside the pass-through
/// names is refused with READ_ONLY_FILESYSTEM when it ends; reads, the writes below `/tmp`, `/run`,
/// `/data`, `/dev` and `/proc`, and every walk of the boot profile are as they were.
#[test]
fn a_layered_root_refuses_the_writes_outside_the_pass_through_names() {
    use crate::resolve::Intent;
    use proto_fs::{CHANGES, CREATE, READ_ONLY, READ_WRITE, TRUNCATE, WRITE_ONLY};
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    // The directories /etc and /tmp are the first names of the file service in a test.
    let etc = r.storage.lookup(ROOT, b"etc").unwrap();
    create(&mut r, etc, b"passwd", REG, 0o644);
    let tmp = r.storage.lookup(ROOT, b"tmp").unwrap();
    let tmp_a = create(&mut r, tmp, b"a", DIR, 0o777);
    create(&mut r, tmp_a, b"f", REG, 0o644);
    let tmp_link = create(&mut r, tmp, b"link", SYMLINK, 0o777);
    r.storage
        .write(tmp_link, ROOT_ACCOUNT, 0, b"/etc/passwd")
        .unwrap();
    r.storage.state.set_layered(true);
    // Until GUARD the layered service refuses nothing: a machine with no data volume writes to the
    // memory of the service. The guard is one way.
    assert!(!r.storage.state.guarded());
    let before = guarded_walk(
        &mut r,
        b"/etc/new",
        Intent::Open {
            flags: CREATE | READ_WRITE,
        },
        true,
        false,
    );
    assert!(matches!(before, Ok(Progress::Missing(_))), "{before:?}");
    assert!(r.storage.state.set_guarded());
    assert!(r.storage.state.set_guarded(), "a repeat changes nothing");
    assert!(r.storage.state.guarded());
    let refused = Err(proto_fs::READ_ONLY_FILESYSTEM);
    let open = |flags| Intent::Open { flags };
    let found = |p: Result<Progress, u32>| matches!(p, Ok(Progress::Found(_)));
    let missing = |p: Result<Progress, u32>| matches!(p, Ok(Progress::Missing(_)));
    // Reads are never refused.
    for path in [&b"/etc/passwd"[..], b"/etc", b"/", b"/tmp/a/f"] {
        assert!(
            found(guarded_walk(&mut r, path, open(READ_ONLY), true, false)),
            "{path:?}"
        );
    }
    assert!(found(guarded_walk(
        &mut r,
        b"/etc/passwd",
        Intent::Lookup { follow: true },
        true,
        false
    )));
    // A write open of a file outside the names: refused, whatever way it writes.
    for flags in [
        WRITE_ONLY,
        READ_WRITE,
        READ_ONLY | TRUNCATE,
        READ_ONLY | CHANGES,
    ] {
        assert_eq!(
            guarded_walk(&mut r, b"/etc/passwd", open(flags), true, false),
            refused,
            "{flags}"
        );
    }
    // A create outside the names is refused, one below /tmp is not.
    assert_eq!(
        guarded_walk(&mut r, b"/etc/new", open(CREATE | WRITE_ONLY), true, false),
        refused
    );
    assert!(missing(guarded_walk(
        &mut r,
        b"/tmp/new",
        open(CREATE | WRITE_ONLY),
        true,
        false
    )));
    assert!(missing(guarded_walk(
        &mut r,
        b"/tmp/a/new",
        open(CREATE | WRITE_ONLY),
        true,
        false
    )));
    assert!(found(guarded_walk(
        &mut r,
        b"/tmp/a/f",
        open(READ_WRITE | TRUNCATE),
        true,
        false
    )));
    // A create of a name that exists, with a read only access, writes nothing.
    assert!(found(guarded_walk(
        &mut r,
        b"/etc/passwd",
        open(CREATE | READ_ONLY),
        true,
        false
    )));
    // A link below /tmp that leads out is no way to write: the walk ends at the link with a
    // redirect to the name it leads to (the layer service decides it), and that name is refused.
    assert_eq!(
        guarded_walk(&mut r, b"/tmp/link", open(WRITE_ONLY), true, false),
        Err(proto_fs::REDIRECT)
    );
    assert_eq!(
        guarded_walk(&mut r, b"/etc/passwd", open(WRITE_ONLY), true, false),
        refused
    );
    // The creation of names, the removal and the rename, the links.
    assert_eq!(
        guarded_walk(&mut r, b"/etc/sub", Intent::DirectoryCreate, true, false),
        refused
    );
    assert!(missing(guarded_walk(
        &mut r,
        b"/tmp/sub",
        Intent::DirectoryCreate,
        true,
        false
    )));
    for intent in [Intent::FifoCreate, Intent::SymbolicLinkCreate] {
        assert_eq!(
            guarded_walk(&mut r, b"/etc/x", intent, true, false),
            refused
        );
        assert!(missing(guarded_walk(
            &mut r, b"/tmp/x", intent, true, false
        )));
    }
    // A call that only creates a name finds it there and writes nothing: the walk lets it
    // through, and the call answers EEXIST (issue 1258).
    let exclusive = open(CREATE | proto_fs::EXCLUSIVE | WRITE_ONLY);
    for path in [&b"/tmp"[..], b"/tmp/", b"/etc", b"/etc/passwd"] {
        for intent in [
            Intent::DirectoryCreate,
            Intent::FifoCreate,
            Intent::SymbolicLinkCreate,
            exclusive,
        ] {
            let walk = guarded_walk(&mut r, path, intent, true, false);
            assert!(found(walk), "{path:?} {intent:?}: {walk:?}");
        }
    }
    let destination = Intent::Namespace {
        path: crate::namespace::NamespacePath::Destination,
    };
    // `link` makes its new name too.
    let mut link =
        Resolve::with_intent(&mut r.storage, b"/etc/passwd", ROOT, ADMIN, destination).unwrap();
    link.guard_layered(true);
    link.for_link();
    let walk = intent_ready(&mut r, &mut link, ADMIN).map(|(progress, _)| progress);
    link.release(&mut r.storage);
    assert!(found(walk), "link: {walk:?}");
    // `rename` onto a name that is there replaces it.
    assert_eq!(
        guarded_walk(&mut r, b"/etc/passwd", destination, true, false),
        refused
    );
    let victim = Intent::Namespace {
        path: crate::namespace::NamespacePath::Victim,
    };
    assert_eq!(
        guarded_walk(&mut r, b"/etc/passwd", victim, true, false),
        refused
    );
    assert!(found(guarded_walk(
        &mut r,
        b"/tmp/a/f",
        victim,
        true,
        false
    )));
    let destination = Intent::Namespace {
        path: crate::namespace::NamespacePath::Destination,
    };
    assert_eq!(
        guarded_walk(&mut r, b"/etc/moved", destination, true, false),
        refused
    );
    assert!(missing(guarded_walk(
        &mut r,
        b"/tmp/moved",
        destination,
        true,
        false
    )));
    // A change of attributes is refused, a check of access (the same intent) is not.
    let metadata = Intent::Metadata {
        path: crate::metadata::MetadataPath {
            follow: true,
            real: false,
        },
    };
    assert_eq!(
        guarded_walk(&mut r, b"/etc/passwd", metadata, true, true),
        refused
    );
    assert!(found(guarded_walk(
        &mut r,
        b"/etc/passwd",
        metadata,
        true,
        false
    )));
    assert!(found(guarded_walk(
        &mut r,
        b"/tmp/a/f",
        metadata,
        true,
        true
    )));
    // The root takes the creation of a pass-through directory and no other change.
    assert!(missing(guarded_walk(
        &mut r,
        b"/run",
        Intent::DirectoryCreate,
        true,
        false
    )));
    assert_eq!(
        guarded_walk(&mut r, b"/other", Intent::DirectoryCreate, true, false),
        refused
    );
    assert_eq!(guarded_walk(&mut r, b"/", metadata, true, true), refused);
    // The boot profile writes as it did, and an image whose root is not layered has no guard.
    assert!(found(guarded_walk(
        &mut r,
        b"/etc/passwd",
        open(WRITE_ONLY),
        false,
        false
    )));
    assert!(missing(guarded_walk(
        &mut r,
        b"/etc/new",
        open(CREATE | WRITE_ONLY),
        false,
        false
    )));
    r.storage.state.set_layered(false);
    assert!(found(guarded_walk(
        &mut r,
        b"/etc/passwd",
        open(WRITE_ONLY),
        true,
        false
    )));
    assert!(missing(guarded_walk(
        &mut r,
        b"/etc/new",
        Intent::DirectoryCreate,
        true,
        false
    )));
}

/// The redirect the walk of `path` ends with as a POSIX session of a layered image (`guarded`):
/// the path and the links it had expanded; None when it ended otherwise.
fn bounced(r: &mut Ram<'_>, path: &[u8], guarded: bool) -> Option<(Vec<u8>, u32)> {
    use crate::resolve::Intent;
    let mut resolver = Resolve::with_intent(
        &mut r.storage,
        path,
        ROOT,
        ADMIN,
        Intent::Lookup { follow: true },
    )
    .unwrap();
    if guarded {
        resolver.guard_layered(false);
    }
    let result = intent_ready(r, &mut resolver, ADMIN);
    let found = (result == Err(proto_fs::REDIRECT))
        .then(|| resolver.redirect().map(|(p, links)| (p.to_vec(), links)))
        .flatten();
    resolver.release(&mut r.storage);
    found
}

/// A layered root: the expansion of a link and a `..` of a walk of a POSIX session end it with a
/// redirect that routes by the path, so the merged view of the layer service decides what they
/// lead to; the boot profile and an image that is not layered walk as they did.
#[test]
fn a_layered_root_sends_a_link_and_a_parent_back_to_the_merged_view() {
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let etc = r.storage.lookup(ROOT, b"etc").unwrap();
    create(&mut r, etc, b"passwd", REG, 0o644);
    let usr = create(&mut r, ROOT, b"usr", DIR, 0o755);
    let lib = create(&mut r, usr, b"lib", DIR, 0o755);
    create(&mut r, lib, b"libc", REG, 0o644);
    let bin = create(&mut r, usr, b"bin", DIR, 0o755);
    let link = |r: &mut Ram<'_>, parent, name: &[u8], text: &[u8]| {
        let l = create(r, parent, name, SYMLINK, 0o777);
        r.storage.write(l, ROOT_ACCOUNT, 0, text).unwrap();
    };
    link(&mut r, ROOT, b"lib", b"usr/lib");
    link(&mut r, ROOT, b"abs", b"/usr/lib");
    link(&mut r, bin, b"up", b"../lib");
    link(&mut r, bin, b"up2", b"../../etc/passwd");
    link(&mut r, bin, b"self", b"..");
    let tmp = r.storage.lookup(ROOT, b"tmp").unwrap();
    link(&mut r, tmp, b"near", b"far");
    link(&mut r, tmp, b"out", b"../etc");
    r.storage.state.set_layered(true);
    r.storage.state.set_guarded();
    let to = |path: &[u8]| Some((path.to_vec(), 1));
    // A link of the root: the text follows the root; an absolute text stands alone; what is left
    // of the path comes after.
    assert_eq!(bounced(&mut r, b"/lib/libc", true), to(b"/usr/lib/libc"));
    assert_eq!(bounced(&mut r, b"/lib", true), to(b"/usr/lib"));
    assert_eq!(bounced(&mut r, b"/abs/libc", true), to(b"/usr/lib/libc"));
    // A link in a directory: the text follows the directory, and the `..` it begins with take
    // the directory's last names.
    assert_eq!(
        bounced(&mut r, b"/usr/bin/up/libc", true),
        to(b"/usr/lib/libc")
    );
    assert_eq!(bounced(&mut r, b"/usr/bin/up2", true), to(b"/etc/passwd"));
    assert_eq!(bounced(&mut r, b"/usr/bin/self/lib", true), to(b"/usr/lib"));
    // A link below the pass-through names bounces too: the layer service routes the new path (a
    // path out of them is the root's).
    assert_eq!(bounced(&mut r, b"/tmp/near", true), to(b"/tmp/far"));
    assert_eq!(
        bounced(&mut r, b"/tmp/out/passwd", true),
        to(b"/etc/passwd")
    );
    // A `..` in the path (the POSIX layer takes them out first, but a walk that meets one) goes
    // to the directory above, with what is left of the path.
    assert_eq!(
        bounced(&mut r, b"/usr/bin/../lib/libc", true),
        Some((b"/usr/lib/libc".to_vec(), 0))
    );
    assert_eq!(bounced(&mut r, b"/usr/..", true), Some((b"/".to_vec(), 0)));
    assert_eq!(
        bounced(&mut r, b"/tmp/../etc/passwd", true),
        Some((b"/etc/passwd".to_vec(), 0))
    );
    // A path with no link and no `..` is walked as it was, a link that is the end of a walk
    // that does not follow it is not expanded, the boot profile is not bounced, and an image that
    // is not layered has no bounce.
    assert_eq!(bounced(&mut r, b"/usr/lib/libc", true), None);
    assert_eq!(bounced(&mut r, b"/lib/libc", false), None);
    r.storage.state.set_layered(false);
    assert_eq!(bounced(&mut r, b"/lib/libc", true), None);
}

/// A layered root that has not been guarded (a machine with no data volume never is) follows its
/// links and its `..` itself: no walk ends in a redirect, so a program of that machine runs
/// through links such as `/bin/ash`. The break `break-ramfs-bounce-early` bounces them all the
/// same, which the diskless boot of `layer-posix boot breaks` catches in the probe `bare`.
#[test]
fn a_layered_root_that_is_not_guarded_resolves_its_links_and_parents_in_the_ram_service() {
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let usr = create(&mut r, ROOT, b"usr", DIR, 0o755);
    let lib = create(&mut r, usr, b"lib", DIR, 0o755);
    create(&mut r, lib, b"libc", REG, 0o644);
    let l = create(&mut r, ROOT, b"lib", SYMLINK, 0o777);
    r.storage.write(l, ROOT_ACCOUNT, 0, b"usr/lib").unwrap();
    r.storage.state.set_layered(true);
    assert!(!r.storage.state.guarded());
    // Not guarded: the link and the `..` are followed here, to the node of the file.
    assert_eq!(bounced(&mut r, b"/lib/libc", true), None);
    assert_eq!(bounced(&mut r, b"/usr/lib/../lib/libc", true), None);
    assert!(walk(&mut r, b"/lib/libc", ADMIN).is_ok());
    // Guarded: the same walk ends in a redirect.
    r.storage.state.set_guarded();
    assert_eq!(
        bounced(&mut r, b"/lib/libc", true),
        Some((b"/usr/lib/libc".to_vec(), 1))
    );
}

/// A walk of a POSIX session of a layered image that starts at a directory below the root (a path
/// against a descriptor) bounces where it reaches the root: by an absolute link, and by a `..` from
/// a directory just below it; a walk that stays below it is expanded as it was.
#[test]
fn a_walk_from_a_descriptor_bounces_where_it_reaches_the_root() {
    use crate::resolve::Intent;
    let mut r = Ram::new(proto_fs::Timestamp::legacy_ns(0));
    let etc = r.storage.lookup(ROOT, b"etc").unwrap();
    create(&mut r, etc, b"passwd", REG, 0o644);
    let tmp = r.storage.lookup(ROOT, b"tmp").unwrap();
    let a = create(&mut r, tmp, b"a", DIR, 0o777);
    create(&mut r, a, b"f", REG, 0o644);
    let link = |r: &mut Ram<'_>, parent, name: &[u8], text: &[u8]| {
        let l = create(r, parent, name, SYMLINK, 0o777);
        r.storage.write(l, ROOT_ACCOUNT, 0, text).unwrap();
    };
    link(&mut r, tmp, b"abs", b"/etc");
    link(&mut r, tmp, b"near", b"a/f");
    r.storage.state.set_layered(true);
    r.storage.state.set_guarded();
    let from = |r: &mut Ram<'_>, path: &[u8], guarded: bool| {
        let mut resolver = Resolve::with_intent(
            &mut r.storage,
            path,
            tmp,
            ADMIN,
            Intent::Lookup { follow: true },
        )
        .unwrap();
        if guarded {
            resolver.guard_layered(false);
        }
        let result = intent_ready(r, &mut resolver, ADMIN);
        let found = (result == Err(proto_fs::REDIRECT))
            .then(|| resolver.redirect().map(|(p, links)| (p.to_vec(), links)))
            .flatten();
        let ended = result.is_ok();
        resolver.release(&mut r.storage);
        (found, ended)
    };
    assert_eq!(
        from(&mut r, b"abs/passwd", true).0,
        Some((b"/etc/passwd".to_vec(), 1))
    );
    assert_eq!(
        from(&mut r, b"a/../../etc/passwd", true).0,
        Some((b"/etc/passwd".to_vec(), 0))
    );
    assert_eq!(from(&mut r, b"..", true).0, Some((b"/".to_vec(), 0)));
    // Below the pass-through names the walk goes on by itself, and the boot profile is not bounced.
    assert!(from(&mut r, b"near", true).1);
    assert!(from(&mut r, b"a/f", true).1);
    assert_eq!(from(&mut r, b"abs/passwd", false).0, None);
}
