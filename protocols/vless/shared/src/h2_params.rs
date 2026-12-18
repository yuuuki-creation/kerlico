//! Xray `h2Params`: a Go `net/http.HTTP2Config` JSON object applied to the XHTTP HTTP/2 server.

use std::io;
use std::time::Duration;

use serde_json::Value;

use crate::go_json::{fold, object};
use crate::http::H2Limits;

const GO_DEFAULT_PING_TIMEOUT: Duration = Duration::from_secs(15);

/// Values as Go's `encoding/json` assigns them. Zero is unset, as in Go.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct H2Params {
    max_streams: i64,
    max_frame: i64,
    decoder_table: i64,
    connection_window: i64,
    stream_window: i64,
    send_ping: i64,
    ping_timeout: i64,
    write_timeout: i64,
}

fn invalid(key: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("h2Params {key}"))
}

fn integer(key: &str, value: &Value) -> io::Result<Option<i64>> {
    match value {
        Value::Null => Ok(None),
        Value::Number(number) => number.as_i64().map(Some).ok_or_else(|| invalid(key)),
        _ => Err(invalid(key)),
    }
}

impl H2Params {
    pub fn parse(text: &str) -> io::Result<Self> {
        let pairs = object(text).map_err(|_| invalid("object"))?.unwrap_or_default();
        let mut params = Self::default();
        for (key, value) in &pairs {
            let slot = match fold(key).as_str() {
                "maxconcurrentstreams" => &mut params.max_streams,
                "maxreadframesize" => &mut params.max_frame,
                "maxdecoderheadertablesize" => &mut params.decoder_table,
                "maxreceivebufferperconnection" => &mut params.connection_window,
                "maxreceivebufferperstream" => &mut params.stream_window,
                "sendpingtimeout" => &mut params.send_ping,
                "pingtimeout" => &mut params.ping_timeout,
                "writebytetimeout" => &mut params.write_timeout,
                "maxencoderheadertablesize" => {
                    // Validated like Go. Kerlico's HPACK encoder never indexes a field, so the limit has no effect.
                    integer(key, value)?;
                    continue;
                }
                "permitprohibitedciphersuites" => {
                    match value {
                        Value::Null | Value::Bool(_) => {}
                        _ => return Err(invalid(key)),
                    }
                    continue;
                }
                "counterror" => {
                    // The Go field is a func, which JSON cannot fill. Only null decodes.
                    if !value.is_null() {
                        return Err(invalid(key));
                    }
                    continue;
                }
                _ => continue,
            };
            if let Some(number) = integer(key, value)? {
                *slot = number;
            }
        }
        Ok(params)
    }

    /// Go's server limits when a setting is zero or outside its valid range.
    pub fn limits(&self, header_list: u32) -> H2Limits {
        fn with_default(value: i64, min: i64, max: i64, default: u32) -> u32 {
            if (min..=max).contains(&value) { value as u32 } else { default }
        }
        let max = i64::from(i32::MAX);
        let mut limits = H2Limits {
            header_list: Some(header_list),
            xhttp_server_settings: true,
            streams: with_default(self.max_streams, 1, max, 250),
            frame_size: with_default(self.max_frame, 16_384, 16_777_215, 1 << 20),
            decoder_table: with_default(self.decoder_table, 1, max, 4096),
            connection_window: with_default(self.connection_window, 65_535, max, 1 << 20),
            stream_window: with_default(self.stream_window, 1, max, 1 << 20),
            ..H2Limits::default()
        };
        if self.send_ping > 0 {
            limits.ping_after = Some(Duration::from_nanos(self.send_ping as u64));
        }
        limits.ping_timeout = if self.ping_timeout >= 1 {
            Duration::from_nanos(self.ping_timeout as u64)
        } else {
            GO_DEFAULT_PING_TIMEOUT
        };
        if self.write_timeout > 0 {
            limits.write_timeout = Some(Duration::from_nanos(self.write_timeout as u64));
        }
        limits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_match_case_insensitively_and_unknown_keys_are_ignored() {
        let params = H2Params::parse(r#"{"maxconcurrentstreams": 7, "MAXREADFRAMESIZE": 32768, "other": [1], "pingtimeout": 5}"#).unwrap();
        let limits = params.limits(8512);
        assert_eq!((limits.streams, limits.frame_size), (7, 32_768));
        assert_eq!(limits.ping_timeout, Duration::from_nanos(5));
    }

    #[test]
    fn last_duplicate_wins_and_null_keeps_the_previous_value() {
        let params = H2Params::parse(r#"{"MaxConcurrentStreams": 3, "maxconcurrentstreams": 9, "MaxConcurrentStreams": null}"#).unwrap();
        assert_eq!(params.limits(1).streams, 9);
    }

    #[test]
    fn go_json_type_errors_reject_the_config() {
        for bad in [
            r#"{"MaxConcurrentStreams": "1"}"#,
            r#"{"MaxConcurrentStreams": 1.5}"#,
            r#"{"MaxConcurrentStreams": 1e3}"#,
            r#"{"SendPingTimeout": true}"#,
            r#"{"PermitProhibitedCipherSuites": 1}"#,
            r#"{"CountError": true}"#,
            r#"[1]"#,
            r#"{"MaxConcurrentStreams": 1"#,
        ] {
            assert!(H2Params::parse(bad).is_err(), "{bad}");
        }
        assert!(H2Params::parse("null").is_ok());
        assert!(H2Params::parse(r#"{"CountError": null, "MaxEncoderHeaderTableSize": 4096}"#).is_ok());
    }

    #[test]
    fn out_of_range_values_fall_back_like_go() {
        let params = H2Params::parse(
            r#"{"MaxConcurrentStreams": 4294967296, "MaxReadFrameSize": 100, "MaxReceiveBufferPerConnection": 100,
                "MaxReceiveBufferPerStream": -5, "PingTimeout": -1, "SendPingTimeout": -1}"#,
        )
        .unwrap();
        assert_eq!(params.limits(1), H2Params::default().limits(1));
        let wrapped = H2Params::parse(r#"{"MaxConcurrentStreams": -1}"#).unwrap();
        assert_eq!(wrapped.limits(1).streams, 250);
    }

}
