// Copied from stafeto/relibc at commit 9d528374e4b39a70304d74bb7dc050b0f34b83ba (tag pin-9d528374), file src/header/netdb/linux.rs.
// The text below the marker is items of that file, in order, one blank line between them, byte for byte; check-pin.py compares it with the
// source of the pin, and a pin that moves needs the copy refreshed (docs/fuzzing.md).
// ---- relibc source below ----
/// Name servers kept from `resolv.conf` (`MAXNS` of glibc and musl).
const MAX_SERVERS: usize = 3;

/// The addresses of the first three `nameserver` lines of `text`. Blank
/// lines and lines starting with `#` or `;` are skipped, so are the
/// `search`, `domain` and `options` lines.
pub fn parse_nameservers(text: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        if let Some(address) = words.next() {
            servers.push(address.into());
            if servers.len() == MAX_SERVERS {
                break;
            }
        }
    }
    servers
}
