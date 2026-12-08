//! TLS settings in one form whichever dialect a url spells them in, settled against the server where a
//! consumer cannot say "verify if offered", and the pool's TLS mode they give.

use std::path::PathBuf;

use litellm_db::SslMode;

use crate::query::{Key, Query, SslModeText};

/// How quaint checks the server's certificate, as `sslaccept` spells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::EnumString, strum::IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub(crate) enum SslAccept {
    Strict,
    AcceptInvalidCerts,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum When {
    IfOffered,
    Required,
}

/// The CAs a server's certificate is checked against, as libpq's `sslrootcert` spells them.
#[derive(Clone, Debug, PartialEq, Eq, strum::Display, strum::EnumString)]
#[strum(serialize_all = "snake_case")]
pub(crate) enum Roots {
    System,
    #[strum(default, transparent)]
    File(String),
}

impl Roots {
    fn file(self) -> Option<PathBuf> {
        match self {
            Self::System => None,
            Self::File(path) => Some(PathBuf::from(path)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Check {
    Chain,
    ChainAndHost,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Verify {
    pub check: Check,
    pub roots: Roots,
}

/// What a url asks of TLS, whichever dialect spelled it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Tls {
    Off,
    On { when: When, verify: Option<Verify> },
}

/// TLS a consumer without a verify-if-offered mode can take: verification only ever comes with required TLS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SettledTls {
    Off,
    IfOffered,
    Required(Option<Verify>),
}

/// Where a connection goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Server {
    Tcp { host: String, port: u16 },
    Socket(PathBuf),
}

/// `Tls` on its way to `SettledTls`. `Ask` names the one server whose answer settles it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Settling {
    Settled(SettledTls),
    Ask {
        host: String,
        port: u16,
        pending: Pending,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Pending(Verify);

impl Pending {
    pub(crate) fn answer(self, tls_offered: bool) -> SettledTls {
        match tls_offered {
            true => SettledTls::Required(Some(self.0)),
            false => SettledTls::Off,
        }
    }
}

impl Tls {
    /// libpq reads `sslrootcert=system` under any mode but `disable` as `verify-full` and refuses a weaker
    /// one, so reading it as `verify-full` fails closed the same way. A check against the system roots always
    /// covers the host, as libpq allows them only under `verify-full`.
    pub(crate) fn read(query: &Query) -> Self {
        let libpq_system_roots = query.get(Key::Sslcert).is_none()
            && query.get(Key::Sslrootcert).map(str::parse) == Some(Ok(Roots::System));
        let mode = match query.ssl_mode() {
            SslModeText::Disable => SslModeText::Disable,
            _ if libpq_system_roots => SslModeText::VerifyFull,
            mode => mode,
        };
        let libpq_check = match mode {
            SslModeText::VerifyCa => Some(Check::Chain),
            SslModeText::VerifyFull => Some(Check::ChainAndHost),
            SslModeText::Disable
            | SslModeText::Prefer
            | SslModeText::Require
            | SslModeText::Unknown => None,
        };
        let libpq_root_cert = query.get(Key::Sslrootcert);
        let strict = query.last(Key::Sslaccept).map_or(
            libpq_check.is_some() || libpq_root_cert.is_some(),
            |accept| accept.parse() != Ok(SslAccept::AcceptInvalidCerts),
        );
        let roots = match (query.get(Key::Sslcert), libpq_root_cert) {
            (Some(path), _) => Roots::File(path.to_owned()),
            (None, Some(text)) => text.parse().unwrap_or(Roots::System),
            (None, None) => Roots::System,
        };
        let check = match roots {
            Roots::System => Check::ChainAndHost,
            Roots::File(_) => libpq_check.unwrap_or(Check::ChainAndHost),
        };
        let verify = (strict && mode != SslModeText::Disable).then_some(Verify { check, roots });
        match when(mode, verify.is_some()) {
            None => Self::Off,
            Some(when) => Self::On { when, verify },
        }
    }

    /// A socket is never asked and settles as if the server offered TLS.
    pub(crate) fn settling(self, server: Server) -> Settling {
        match (self, server) {
            (Self::Off, _) => Settling::Settled(SettledTls::Off),
            (
                Self::On {
                    when: When::Required,
                    verify,
                },
                _,
            ) => Settling::Settled(SettledTls::Required(verify)),
            (
                Self::On {
                    when: When::IfOffered,
                    verify: None,
                },
                _,
            ) => Settling::Settled(SettledTls::IfOffered),
            (
                Self::On {
                    when: When::IfOffered,
                    verify: Some(verify),
                },
                Server::Socket(_),
            ) => Settling::Settled(Pending(verify).answer(true)),
            (
                Self::On {
                    when: When::IfOffered,
                    verify: Some(verify),
                },
                Server::Tcp { host, port },
            ) => Settling::Ask {
                host,
                port,
                pending: Pending(verify),
            },
        }
    }
}

impl SettledTls {
    pub(crate) fn ssl(self) -> (SslMode, Option<PathBuf>) {
        match self {
            Self::Off => (SslMode::Disable, None),
            Self::IfOffered => (SslMode::Prefer, None),
            Self::Required(None) => (SslMode::Require, None),
            Self::Required(Some(Verify { check, roots })) => (check.into(), roots.file()),
        }
    }
}

fn when(mode: SslModeText, verified: bool) -> Option<When> {
    match mode {
        SslModeText::Disable => None,
        SslModeText::Prefer => Some(When::IfOffered),
        SslModeText::Require | SslModeText::VerifyCa | SslModeText::VerifyFull => {
            Some(When::Required)
        }
        SslModeText::Unknown if verified => Some(When::Required),
        SslModeText::Unknown => Some(When::IfOffered),
    }
}

impl From<Check> for SslModeText {
    fn from(check: Check) -> Self {
        match check {
            Check::Chain => Self::VerifyCa,
            Check::ChainAndHost => Self::VerifyFull,
        }
    }
}

impl From<Check> for SslMode {
    fn from(check: Check) -> Self {
        match check {
            Check::Chain => Self::VerifyCa,
            Check::ChainAndHost => Self::VerifyFull,
        }
    }
}
