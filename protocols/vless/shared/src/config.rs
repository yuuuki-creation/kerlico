use std::io;

pub fn reverse_tag(text: &str) -> io::Result<String> {
    if text.trim_start().starts_with('{') {
        #[derive(serde::Deserialize)]
        struct Reverse { tag: String }
        let value: Reverse = serde_json::from_str(text).map_err(io::Error::other)?;
        if value.tag.is_empty() { return Err(io::Error::other("reverse tag is empty")); }
        Ok(value.tag)
    } else { Ok(text.to_string()) }
}

pub fn host_matches(got: &str, want: &str) -> bool {
    fn hostname(host: &str) -> &str {
        if let Some(rest) = host.strip_prefix('[') {
            return rest.split(']').next().unwrap_or(rest);
        }
        if host.matches(':').count() == 1 {
            return host.split(':').next().unwrap_or(host);
        }
        host
    }
    hostname(got).eq_ignore_ascii_case(hostname(want))
}

pub use kerlico_tls::string_list;
