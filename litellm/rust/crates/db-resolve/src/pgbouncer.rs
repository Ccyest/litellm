//! The TLS an in-container PgBouncer connects to Postgres with, as its `server_tls_sslmode` and
//! `server_tls_ca_file` say it. PgBouncer has no verify-if-offered mode, so it settles like libpq's.

use crate::{
    database_url::{DatabaseUrl, InvalidIpv6Url, server},
    probe,
    query::Key,
    tls::{Check, Roots, SettledTls, Settling, Tls, Verify},
};

/// PgBouncer's `server_tls_sslmode`, with the CA file it reads under the verifying modes.
#[derive(Clone, Debug, PartialEq, Eq, strum::IntoStaticStr)]
#[strum(serialize_all = "kebab-case")]
pub enum ConnectOptions {
    Disable,
    Allow,
    Prefer,
    Require,
    VerifyCa { ca_file: String },
    VerifyFull { ca_file: String },
}

impl ConnectOptions {
    pub fn sslmode(&self) -> &'static str {
        self.into()
    }

    pub fn ca_file(&self) -> Option<&str> {
        match self {
            Self::VerifyCa { ca_file } | Self::VerifyFull { ca_file } => Some(ca_file),
            Self::Disable | Self::Allow | Self::Prefer | Self::Require => None,
        }
    }
}

/// A url PgBouncer cannot connect to Postgres for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    UnsupportedSslmode(String),
    NoCaFile,
}

#[derive(strum::EnumString)]
#[strum(serialize_all = "kebab-case")]
enum Mode {
    Disable,
    Allow,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

/// A url read for PgBouncer whose TLS waits on `settle`.
pub struct Unsettled(Reading);

enum Reading {
    /// A url with `sslkey` speaks libpq's client certificate dialect, so its TLS keys are read as written.
    AsWritten {
        sslmode: Option<String>,
        sslrootcert: Option<String>,
    },
    Settling {
        settling: Settling,
        written: Option<String>,
    },
}

/// A host `urlsplit` refuses is refused, as libpq's url is.
pub fn connect_options(url: &str) -> Result<Unsettled, InvalidIpv6Url> {
    let parts = DatabaseUrl::parse(url);
    parts.check_host()?;
    let query = parts.query.unwrap_or_default();
    let written = |key: Key| query.get(key).map(str::to_owned);
    let reading = match query.get(Key::Sslkey) {
        Some(_) => Reading::AsWritten {
            sslmode: written(Key::Sslmode),
            sslrootcert: written(Key::Sslrootcert),
        },
        None => Reading::Settling {
            settling: Tls::read(&query).settling(server(&parts.head, &query)),
            written: written(Key::Sslmode),
        },
    };
    Ok(Unsettled(reading))
}

impl Unsettled {
    /// Asks the server whether it offers TLS only when its answer is what settles the url's TLS.
    pub async fn settle(self) -> Result<ConnectOptions, Refusal> {
        match self.0 {
            Reading::AsWritten {
                sslmode,
                sslrootcert,
            } => as_written(sslmode.as_deref(), sslrootcert.as_deref()),
            Reading::Settling { settling, written } => {
                settled(probe::settle(settling).await, written.as_deref())
            }
        }
    }
}

/// Without a check and without required TLS the mode is passed on as written, so `allow` keeps its meaning.
fn settled(tls: SettledTls, written: Option<&str>) -> Result<ConnectOptions, Refusal> {
    match tls {
        SettledTls::Off => Ok(ConnectOptions::Disable),
        SettledTls::IfOffered => as_written(written, None),
        SettledTls::Required(None) => Ok(ConnectOptions::Require),
        SettledTls::Required(Some(Verify {
            roots: Roots::System,
            ..
        })) => Err(Refusal::NoCaFile),
        SettledTls::Required(Some(Verify {
            check,
            roots: Roots::File(ca_file),
        })) => Ok(match check {
            Check::Chain => ConnectOptions::VerifyCa { ca_file },
            Check::ChainAndHost => ConnectOptions::VerifyFull { ca_file },
        }),
    }
}

fn as_written(sslmode: Option<&str>, sslrootcert: Option<&str>) -> Result<ConnectOptions, Refusal> {
    let mode = match sslmode {
        None => Mode::Prefer,
        Some(text) => text
            .parse()
            .map_err(|_| Refusal::UnsupportedSslmode(text.to_owned()))?,
    };
    let ca_file = || match sslrootcert.map(str::parse) {
        Some(Ok(Roots::File(ca_file))) => Ok(ca_file),
        _ => Err(Refusal::NoCaFile),
    };
    Ok(match mode {
        Mode::Disable => ConnectOptions::Disable,
        Mode::Allow => ConnectOptions::Allow,
        Mode::Prefer => ConnectOptions::Prefer,
        Mode::Require => ConnectOptions::Require,
        Mode::VerifyCa => ConnectOptions::VerifyCa {
            ca_file: ca_file()?,
        },
        Mode::VerifyFull => ConnectOptions::VerifyFull {
            ca_file: ca_file()?,
        },
    })
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::{ConnectOptions, Reading, Refusal, as_written, connect_options, settled};
    use crate::tls::Settling;

    fn options(url: &str, tls_offered: bool) -> Result<ConnectOptions, Refusal> {
        match connect_options(url).unwrap().0 {
            Reading::AsWritten {
                sslmode,
                sslrootcert,
            } => as_written(sslmode.as_deref(), sslrootcert.as_deref()),
            Reading::Settling { settling, written } => {
                let tls = match settling {
                    Settling::Settled(tls) => tls,
                    Settling::Ask { pending, .. } => pending.answer(tls_offered),
                };
                settled(tls, written.as_deref())
            }
        }
    }

    fn verify_full(ca_file: &str) -> Result<ConnectOptions, Refusal> {
        Ok(ConnectOptions::VerifyFull {
            ca_file: ca_file.to_owned(),
        })
    }

    #[rstest]
    #[case::no_tls_keys("", Ok(ConnectOptions::Prefer))]
    #[case::a_blank_mode_is_unset("?sslmode=", Ok(ConnectOptions::Prefer))]
    #[case::allow_keeps_its_meaning("?sslmode=allow", Ok(ConnectOptions::Allow))]
    #[case::a_mode_in_another_case(
        "?sslmode=REQUIRE",
        Err(Refusal::UnsupportedSslmode("REQUIRE".to_owned()))
    )]
    #[case::disable_drops_the_ca("?sslmode=disable&sslcert=/ca.pem", Ok(ConnectOptions::Disable))]
    #[case::require_without_a_check("?sslmode=require", Ok(ConnectOptions::Require))]
    #[case::accept_invalid_certs_does_not_check(
        "?sslmode=require&sslcert=/ca.pem&sslaccept=accept_invalid_certs",
        Ok(ConnectOptions::Require)
    )]
    #[case::verify_ca_stays_chain_only(
        "?sslmode=verify-ca&sslrootcert=/ca.pem",
        Ok(ConnectOptions::VerifyCa { ca_file: "/ca.pem".to_owned() })
    )]
    #[case::quaint_strict(
        "?sslmode=require&sslaccept=strict&sslcert=/ca.pem",
        verify_full("/ca.pem")
    )]
    #[case::strict_without_a_ca("?sslmode=require&sslaccept=strict", Err(Refusal::NoCaFile))]
    #[case::the_system_roots("?sslrootcert=system", Err(Refusal::NoCaFile))]
    #[case::a_client_key_keeps_the_mode_as_written(
        "?sslkey=/key.pem&sslcert=/client.pem&sslmode=require&sslaccept=strict",
        Ok(ConnectOptions::Require)
    )]
    #[case::a_client_key_reads_the_root_cert_as_written(
        "?sslkey=/key.pem&sslmode=verify-ca&sslrootcert=/ca.pem",
        Ok(ConnectOptions::VerifyCa { ca_file: "/ca.pem".to_owned() })
    )]
    #[case::a_client_key_with_the_system_roots(
        "?sslkey=/key.pem&sslmode=verify-full&sslrootcert=system",
        Err(Refusal::NoCaFile)
    )]
    #[case::a_client_key_with_an_unknown_mode(
        "?sslkey=/key.pem&sslmode=bogus",
        Err(Refusal::UnsupportedSslmode("bogus".to_owned()))
    )]
    fn a_url_settles_into_pgbouncer_server_tls(
        #[case] query: &str,
        #[case] expected: Result<ConnectOptions, Refusal>,
    ) {
        let url = format!("postgresql://u@db.example.com/litellm{query}");

        assert_eq!(options(&url, true), expected);
    }

    #[rstest]
    #[case::offered(true, verify_full("/ca.pem"))]
    #[case::refused(false, Ok(ConnectOptions::Disable))]
    fn a_check_only_if_offered_follows_the_servers_answer(
        #[values(
            "?sslrootcert=/ca.pem",
            "?sslmode=prefer&sslcert=/ca.pem&sslaccept=strict"
        )]
        query: &str,
        #[case] tls_offered: bool,
        #[case] expected: Result<ConnectOptions, Refusal>,
    ) {
        let url = format!("postgresql://u@db.example.com/litellm{query}");

        assert_eq!(options(&url, tls_offered), expected);
    }

    #[rstest]
    #[case::the_urls_own_host("postgresql://u@db.example.com:6543/litellm?sslrootcert=/ca.pem", Some(("db.example.com", 6543)))]
    #[case::the_host_a_host_parameter_names(
        "postgresql://u@db.invalid:6543/litellm?host=127.0.0.1&sslrootcert=/ca.pem",
        Some(("127.0.0.1", 6543))
    )]
    #[case::no_server_for_a_socket_directory(
        "postgresql://u@db.invalid/litellm?host=/run/postgresql&sslrootcert=/ca.pem",
        None
    )]
    fn the_server_asked_is_the_one_postgres_is_reached_at(
        #[case] url: &str,
        #[case] asked: Option<(&str, u16)>,
    ) {
        let Reading::Settling { settling, .. } = connect_options(url).unwrap().0 else {
            panic!("{url} is read as written");
        };
        let server = match settling {
            Settling::Ask { host, port, .. } => Some((host, port)),
            Settling::Settled(_) => None,
        };

        assert_eq!(server, asked.map(|(host, port)| (host.to_owned(), port)));
    }

    #[rstest]
    #[case::verify_ca(ConnectOptions::VerifyCa { ca_file: "/ca.pem".to_owned() }, "verify-ca", Some("/ca.pem"))]
    #[case::verify_full(ConnectOptions::VerifyFull { ca_file: "/ca.pem".to_owned() }, "verify-full", Some("/ca.pem"))]
    #[case::allow(ConnectOptions::Allow, "allow", None)]
    fn the_settings_are_spelled_as_pgbouncer_reads_them(
        #[case] options: ConnectOptions,
        #[case] sslmode: &str,
        #[case] ca_file: Option<&str>,
    ) {
        assert_eq!((options.sslmode(), options.ca_file()), (sslmode, ca_file));
    }

    #[test]
    fn a_host_urlsplit_refuses_is_refused() {
        assert!(connect_options("postgresql://u@[db/litellm?sslmode=require").is_err());
    }
}
