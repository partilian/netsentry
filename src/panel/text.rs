//! Wording of the panel.

/// "1.5 MB/s"
pub fn speed(bytes: u64) -> String {
    size(bytes) + "/s"
}

/// "1.5 MB"
pub fn size(bytes: u64) -> String {
    let mut value = bytes as f64;
    for unit in ["B", "KB", "MB"] {
        if value < 1023.95 {
            return if unit == "B" { format!("{bytes} {unit}") } else { format!("{value:.1} {unit}") };
        }
        value /= 1024.0;
    }
    format!("{value:.1} GB")
}

/// "1 connection", "2 connections"
pub fn count(number: usize, word: &str) -> String {
    format!("{number} {word}{}", if number == 1 { "" } else { "s" })
}

pub fn addresses(number: usize) -> String {
    format!("{number} address{}", if number == 1 { "" } else { "es" })
}

/// The country of an address in words.
pub fn country(ip: &str) -> Option<&'static str> {
    netsentry::country::name(ip.parse().ok()?)
}

/// The service gives reasons in lower case.
pub fn reason(text: &str) -> String {
    let mut letters = text.chars();
    letters.next().map_or(String::new(), |first| first.to_uppercase().chain(letters).collect())
}

pub fn state(name: &str) -> &str {
    match name {
        "syn-sent" => "connecting",
        "syn-received" => "accepting",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speeds_and_counts_read_well() {
        assert_eq!(speed(0), "0 B/s");
        assert_eq!(speed(1536), "1.5 KB/s");
        assert_eq!(speed(3 << 30), "3.0 GB/s");
        assert_eq!((addresses(1), addresses(2)), ("1 address".into(), "2 addresses".into()));
        assert_eq!(count(1, "connection"), "1 connection");
        assert_eq!(count(21, "connection"), "21 connections");
    }

    #[test]
    fn reasons_start_with_a_capital() {
        assert_eq!(reason("address of mining pool a.example"), "Address of mining pool a.example");
        assert_eq!(reason(""), "");
    }
}
