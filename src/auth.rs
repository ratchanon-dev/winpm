use std::fs;
use std::path::Path;
use std::str::FromStr;

use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::db::Role;

pub const PASS_PUBLIC_KEY_PATH: &str = r"C:\ProgramData\WinPM\pass_public.pem";
pub const PASS_PUBLIC_KEY_ENV: &str = "WINPM_PASS_PUBLIC_KEY";
pub const PASS_ISSUER: &str = "winpm-central-auth";
pub const ALLOWED_PASS_DOMAIN: &str = "@fellowlis.com";
pub const PASS_EXP_LEEWAY_SECS: u64 = 120;
pub const MAX_PASS_SESSION_SECS: usize = 9 * 3600;

pub const DEFAULT_PASS_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----\n\
MCowBQYDK2VwAyEAz6X0d3mJ+2kR9tQ1vB8nL4pY7wK5cM3sF0gH6jV2xA8=\n\
-----END PUBLIC KEY-----";

#[derive(Clone)]
pub struct PassVerifier {
    decoding_key: DecodingKey,
    key_source: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessPassClaims {
    pub sub: String,
    pub role: String,
    pub iss: String,
    pub exp: usize,
    #[serde(default)]
    pub iat: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct VerifiedAccessPass {
    pub email: String,
    pub role: Role,
    pub exp: usize,
}

impl PassVerifier {
    pub fn load_on_startup() -> Self {
        let file_path = Path::new(PASS_PUBLIC_KEY_PATH);
        if file_path.is_file() {
            match fs::read_to_string(file_path) {
                Ok(pem) if !pem.trim().is_empty() => {
                    let normalized = normalize_pem(&pem);
                    match DecodingKey::from_ed_pem(normalized.as_bytes()) {
                        Ok(decoding_key) => {
                            info!(
                                "Loaded Access Pass Ed25519 public key from {}",
                                PASS_PUBLIC_KEY_PATH
                            );
                            return Self {
                                decoding_key,
                                key_source: "file",
                            };
                        }
                        Err(err) => {
                            warn!(
                                "Invalid Ed25519 public key in {}: {err}; trying fallback sources",
                                PASS_PUBLIC_KEY_PATH
                            );
                        }
                    }
                }
                Ok(_) => {
                    warn!(
                        "Access Pass public key file {} is empty; trying fallback sources",
                        PASS_PUBLIC_KEY_PATH
                    );
                }
                Err(err) => {
                    warn!(
                        "Failed reading {}: {err}; trying fallback sources",
                        PASS_PUBLIC_KEY_PATH
                    );
                }
            }
        }

        if let Ok(env_pem) = std::env::var(PASS_PUBLIC_KEY_ENV) {
            if !env_pem.trim().is_empty() {
                let normalized = normalize_pem(&env_pem);
                match DecodingKey::from_ed_pem(normalized.as_bytes()) {
                    Ok(decoding_key) => {
                        info!(
                            "Loaded Access Pass Ed25519 public key from environment variable {}",
                            PASS_PUBLIC_KEY_ENV
                        );
                        return Self {
                            decoding_key,
                            key_source: "env",
                        };
                    }
                    Err(err) => {
                        warn!(
                            "Invalid Ed25519 public key in {}: {err}; falling back to built-in key",
                            PASS_PUBLIC_KEY_ENV
                        );
                    }
                }
            }
        }

        let decoding_key = DecodingKey::from_ed_pem(DEFAULT_PASS_PUBLIC_KEY.as_bytes())
            .expect("Built-in DEFAULT_PASS_PUBLIC_KEY must be a valid Ed25519 SPKI PEM");
        info!("Loaded built-in DEFAULT_PASS_PUBLIC_KEY for Access Pass authentication");

        Self {
            decoding_key,
            key_source: "builtin",
        }
    }

    pub fn key_source(&self) -> &'static str {
        self.key_source
    }

    pub fn verify_pass_token(&self, pass_token: &str) -> Result<VerifiedAccessPass, String> {
        let trimmed = pass_token.trim();
        if trimmed.is_empty() {
            return Err("Access Pass token is required".to_string());
        }

        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.leeway = PASS_EXP_LEEWAY_SECS;
        validation.validate_exp = true;
        validation.set_issuer(&[PASS_ISSUER]);
        validation.set_required_spec_claims(&["exp", "iss", "sub"]);

        let token_data = decode::<AccessPassClaims>(trimmed, &self.decoding_key, &validation)
            .map_err(|err| format!("Invalid or expired Access Pass token: {err}"))?;

        let claims = token_data.claims;
        if claims.iss != PASS_ISSUER {
            return Err(format!(
                "Invalid token issuer '{}' (expected '{}')",
                claims.iss, PASS_ISSUER
            ));
        }

        let email = claims.sub.trim().to_ascii_lowercase();
        if !is_valid_fellowlis_email(&email) {
            return Err(format!(
                "Access Pass subject '{}' must be a valid {} email address",
                claims.sub.trim(),
                ALLOWED_PASS_DOMAIN
            ));
        }

        let role = Role::from_str(claims.role.trim()).map_err(|_| {
            format!(
                "Invalid Access Pass role '{}' (expected 'Admin', 'Operator', or 'Viewer')",
                claims.role
            )
        })?;

        Ok(VerifiedAccessPass {
            email,
            role,
            exp: claims.exp,
        })
    }
}

fn is_valid_fellowlis_email(email: &str) -> bool {
    let Some(local_part) = email.strip_suffix(ALLOWED_PASS_DOMAIN) else {
        return false;
    };
    !local_part.is_empty()
        && !local_part.contains('@')
        && !local_part.chars().any(char::is_whitespace)
}

fn normalize_pem(raw: &str) -> String {
    raw.trim().replace("\\n", "\n")
}
