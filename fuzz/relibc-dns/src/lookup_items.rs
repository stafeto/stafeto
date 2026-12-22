// Copied from stafeto/relibc at commit c05bda04df0e5069455ec976653044fdf5afd232 (tag pin-c05bda04), file src/header/netdb/lookup.rs.
// The text below the marker is items of that file, in order, one blank line between them, byte for byte; check-pin.py compares it with the
// source of the pin, and a pin that moves needs the copy refreshed (docs/fuzzing.md).
// ---- relibc source below ----
/// The address of a dotted quad: four fields of one to three decimal digits,
/// each at most 255. Any other text (a name of four labels such as
/// `logs.eu-central-1.amazonaws.com` included) is `None`, so that it goes to
/// the name server.
pub fn parse_ipv4_string(ip_string: &str) -> Option<u32> {
    let mut octets = [0u8; 4];
    let mut fields = ip_string.trim().split('.');
    for octet in &mut octets {
        let field = fields.next()?;
        if field.is_empty() || field.len() > 3 || !field.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        *octet = field.parse::<u8>().ok()?;
    }
    if fields.next().is_some() {
        return None;
    }
    Some(u32::from_ne_bytes(octets))
}

/// The IPv4 addresses `/etc/hosts` gives to `host`.
fn hosts_file(host: &str) -> Vec<in_addr> {
    use crate::{fs::File, header::fcntl, io::Read};
    let mut text = alloc::string::String::new();
    let Ok(mut file) = File::open(c"/etc/hosts".into(), fcntl::O_RDONLY) else {
        return Vec::new();
    };
    if file.read_to_string(&mut text).is_err() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut words = line.split_whitespace();
        let Some(address) = words.next().and_then(parse_ipv4_string) else {
            continue;
        };
        if words.any(|name| name.eq_ignore_ascii_case(host)) {
            found.push(in_addr { s_addr: address });
        }
    }
    found
}

/// The names `/etc/hosts` gives to the IPv4 address `addr`.
fn hosts_names(addr: &in_addr) -> Vec<Vec<u8>> {
    use crate::{fs::File, header::fcntl, io::Read};
    let mut text = alloc::string::String::new();
    let Ok(mut file) = File::open(c"/etc/hosts".into(), fcntl::O_RDONLY) else {
        return Vec::new();
    };
    if file.read_to_string(&mut text).is_err() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut words = line.split_whitespace();
        if words.next().and_then(parse_ipv4_string) == Some(addr.s_addr) {
            found.extend(words.map(|name| name.as_bytes().to_vec()));
        }
    }
    found
}

fn parse_revdns_answer(data: &[u8]) -> Vec<u8> {
    if data.is_empty() || data[0] == 0 {
        return vec![0];
    }

    let mut cursor = 0;
    let mut index = 0;
    // First byte is a length; discard
    let mut output = data[1..].to_vec();
    let length = data.len() - 1;
    while index < length {
        let offset = data[index] as usize;
        // CVE-2024-21342
        if offset > length {
            return vec![0];
        }
        index = cursor + offset + 1;
        // A label that runs past the data (a missing terminator, or a length
        // byte that points beyond it) leaves no byte of the output to hold
        // its dot.
        if index > length {
            return vec![0];
        }
        // First byte was skipped so index is one less
        output[index - 1] = b'.';
        cursor = index;
    }
    // Response is NUL terminated so we must preserve that for C
    match output.last_mut() {
        Some(nul) => *nul = b'\0',
        // XXX: Likely unreachable
        None => {
            debug_assert!(output.is_empty());
            output = vec![0];
        }
    }
    output
}
