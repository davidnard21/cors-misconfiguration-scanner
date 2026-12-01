use std::io::{self, IsTerminal};
use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use clap::Parser;
use reqwest::blocking::Client;
use reqwest::header::{HeaderMap, ORIGIN};
use url::Url;

#[derive(Parser)]
#[command(about = "Probe a URL for common CORS misconfigurations")]
struct Args {
    /// URL to request
    url: Url,

    /// Additional origin to probe (may be repeated)
    #[arg(long)]
    origin: Vec<String>,

    /// Request timeout in seconds
    #[arg(long, default_value_t = 10)]
    timeout: u64,
}

#[derive(Debug, PartialEq)]
struct Probe {
    origin: String,
    conditional_control: bool,
}

fn probes(url: &Url, custom: &[String]) -> Vec<Probe> {
    let mut probes = vec![
        Probe {
            origin: "http://evil.com".into(),
            conditional_control: false,
        },
        Probe {
            origin: "https://evil.com".into(),
            conditional_control: false,
        },
        Probe {
            origin: "null".into(),
            conditional_control: false,
        },
    ];
    if let Some(host) = url.host_str() {
        // IP addresses cannot be used as the DNS suffixes of these probes.
        if host.parse::<IpAddr>().is_err() && !host.starts_with('[') {
            let host = host.trim_end_matches('.');
            probes.push(Probe {
                origin: format!("https://{host}.evil.com"),
                conditional_control: false,
            });
            probes.push(Probe {
                origin: format!("https://evil.{host}"),
                conditional_control: true,
            });
        }
    }
    for origin in custom {
        if !probes.iter().any(|probe| probe.origin == *origin) {
            probes.push(Probe {
                origin: origin.clone(),
                conditional_control: true,
            });
        }
    }
    probes
}

#[derive(Debug, PartialEq)]
enum Assessment {
    CredentialedReflection,
    UncredentialedReflection,
    WildcardWithCredentials,
    Wildcard,
    NotAllowed,
}

fn assess(headers: &HeaderMap, origin: &str) -> Assessment {
    let allowed = headers
        .get("access-control-allow-origin")
        .and_then(|v| v.to_str().ok());
    let credentials = headers
        .get("access-control-allow-credentials")
        .and_then(|v| v.to_str().ok())
        == Some("true");
    match allowed {
        Some("*") if credentials => Assessment::WildcardWithCredentials,
        Some("*") => Assessment::Wildcard,
        Some(value) if value == origin && credentials => Assessment::CredentialedReflection,
        Some(value) if value == origin => Assessment::UncredentialedReflection,
        _ => Assessment::NotAllowed,
    }
}

fn paint(text: &str, color: &str, enabled: bool) -> String {
    if enabled {
        format!("\x1b[{color}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(
        matches!(args.url.scheme(), "http" | "https"),
        "URL must use http or https"
    );
    let color = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let client = Client::builder()
        .timeout(Duration::from_secs(args.timeout))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Failed to create HTTP client")?;

    println!("URL: {}", args.url);
    let mut failures = 0;
    for probe in probes(&args.url, &args.origin) {
        println!(
            "\n{}",
            paint(&format!("Origin: {}", probe.origin), "1;36", color)
        );
        if probe.conditional_control {
            println!("  Note: impact depends on whether an attacker can control this origin.");
        }
        let response = match client
            .get(args.url.clone())
            .header(ORIGIN, &probe.origin)
            .send()
        {
            Ok(response) => response,
            Err(error) => {
                failures += 1;
                eprintln!("  Request failed for {}: {error}", probe.origin);
                continue;
            }
        };
        println!("  Status: {}", response.status());
        for name in [
            "access-control-allow-origin",
            "access-control-allow-credentials",
            "access-control-expose-headers",
        ] {
            let value = response
                .headers()
                .get(name)
                .map(|v| v.to_str().unwrap_or("<invalid value>"));
            println!("  {name}: {}", value.unwrap_or("not present"));
        }
        let (message, shade) = match assess(response.headers(), &probe.origin) {
            Assessment::CredentialedReflection => (
                "HIGH: origin allowed with credentials; sensitive responses may be readable if the origin is attacker-controlled.",
                "1;31",
            ),
            Assessment::UncredentialedReflection => (
                "Origin allowed without credentials; publicly accessible responses may be readable cross-origin.",
                "33",
            ),
            Assessment::WildcardWithCredentials => (
                "Wildcard origin: browsers reject credentialed CORS access with '*'; non-credentialed access may be allowed.",
                "33",
            ),
            Assessment::Wildcard => (
                "Wildcard origin: non-credentialed cross-origin access may be allowed.",
                "33",
            ),
            Assessment::NotAllowed => (
                "This response does not allow the tested origin. Other origins may behave differently.",
                "32",
            ),
        };
        println!("  {}", paint(message, shade, color));
    }
    ensure!(failures == 0, "{failures} probe(s) failed; scan incomplete");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{
        ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue,
    };

    fn headers(origin: Option<&str>, credentials: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(origin) = origin {
            headers.insert(
                ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_str(origin).unwrap(),
            );
        }
        if let Some(credentials) = credentials {
            headers.insert(
                ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_str(credentials).unwrap(),
            );
        }
        headers
    }

    #[test]
    fn builds_probes_from_hostname_not_path_or_port() {
        let url = Url::parse("https://example.com:8443/path").unwrap();
        let origins: Vec<_> = probes(&url, &[]).into_iter().map(|p| p.origin).collect();
        assert_eq!(
            origins,
            [
                "http://evil.com",
                "https://evil.com",
                "null",
                "https://example.com.evil.com",
                "https://evil.example.com"
            ]
        );
    }

    #[test]
    fn skips_ip_derived_probes_and_deduplicates_custom_origins() {
        let url = Url::parse("http://[::1]/").unwrap();
        assert_eq!(
            probes(&url, &["null".into(), "https://custom.test".into()]).len(),
            4
        );
    }

    #[test]
    fn evaluates_only_the_origin_sent() {
        let headers = headers(Some("https://evil.com"), Some("true"));
        assert_eq!(
            assess(&headers, "https://evil.com"),
            Assessment::CredentialedReflection
        );
        assert_eq!(assess(&headers, "http://evil.com"), Assessment::NotAllowed);
        assert_eq!(assess(&headers, "null"), Assessment::NotAllowed);
    }

    #[test]
    fn handles_null_wildcard_and_missing_credentials() {
        assert_eq!(
            assess(&headers(Some("null"), Some("true")), "null"),
            Assessment::CredentialedReflection
        );
        assert_eq!(
            assess(&headers(Some("null"), None), "null"),
            Assessment::UncredentialedReflection
        );
        assert_eq!(
            assess(&headers(Some("*"), Some("true")), "null"),
            Assessment::WildcardWithCredentials
        );
        assert_eq!(
            assess(&headers(Some("*"), None), "null"),
            Assessment::Wildcard
        );
        assert_eq!(assess(&headers(None, None), "null"), Assessment::NotAllowed);
    }
}
