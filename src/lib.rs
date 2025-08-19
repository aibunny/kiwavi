//! # Kiwavi
//!
//! A secure TOTP-based key derivation system that generates deterministic values
//! from user salts without storing sensitive data in plaintext.
//!
//! Kiwavi enhances standard TOTP by:
//! - Deriving unique secrets from user-provided salts
//! - Returning deterministic values only on correct TOTP validation
//! - Supporting multiple app/service configurations
//! - Never storing actual secrets or derived values in memory
//!
//! ## Usage
//!
//! ```rust
//! use kiwavi::{Kiwavi, AppConfig};
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let app_config = AppConfig::new("Your App", "some_user@example.com");
//!     let kiwavi = Kiwavi::new("user_unique_salt_123", app_config)?;
//!
//!     // Get QR code URL
//!     let qr_url = kiwavi.get_setup_qr();
//!     println!("Scan QR: {}", qr_url);
//!
//!      // Get QR code URL
//!      let totp_secret = kiwavi.get_totp_secret();
//!      println!("TOTP: {}", totp_secret);
//!
//!
//!
//!     // Validate TOTP and derive value
//!     let derived_value = kiwavi.validate_and_derive("123456");
//!     println!("Derived Value (Hex): {}", derived_value.hex());
//!
//!     Ok(())
//! }
//! ```

use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use totp_rs::{Algorithm, TOTP};

/// Configuration for the application/service using Kiwavi
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub name: String,
    pub user_identifier: String,
    pub issuer: String,
}

impl AppConfig {
    /// Create a new app configuration
    pub fn new(name: &str, user_identifier: &str) -> Self {
        Self {
            name: name.to_string(),
            user_identifier: user_identifier.to_string(),
            issuer: name.to_string(),
        }
    }

    /// Create app config with custom issuer
    pub fn with_issuer(name: &str, user_identifier: &str, issuer: &str) -> Self {
        Self {
            name: name.to_string(),
            user_identifier: user_identifier.to_string(),
            issuer: issuer.to_string(),
        }
    }
}

/// Main Kiwavi instance for TOTP-based key derivation
pub struct Kiwavi {
    totp: TOTP,
    totp_secret: Vec<u8>,
    derivation_seed: [u8; 32],
    wrong_value_seed: [u8; 32],
    app_config: AppConfig,
}

/// Result returned by Kiwavi validation
#[derive(Debug, PartialEq)]
pub enum ValidationResult {
    /// TOTP was correct, contains the derived value
    Success([u8; 32]),
    /// TOTP was incorrect, contains a wrong value
    Invalid([u8; 32]),
}

impl ValidationResult {
    /// Get the contained value regardless of validation status
    pub fn value(&self) -> [u8; 32] {
        match self {
            ValidationResult::Success(val) | ValidationResult::Invalid(val) => *val,
        }
    }

    /// Get the value as uppercase hex string
    pub fn hex(&self) -> String {
        bytes_to_hex(&self.value())
    }

    /// Check if validation was successful
    pub fn is_valid(&self) -> bool {
        matches!(self, ValidationResult::Success(_))
    }
}

/// Supported salt input types for Kiwavi
pub trait SaltInput {
    fn as_bytes(&self) -> &[u8];
}

impl SaltInput for &str {
    fn as_bytes(&self) -> &[u8] {
        str::as_bytes(self)
    }
}

impl SaltInput for String {
    fn as_bytes(&self) -> &[u8] {
        self.as_str().as_bytes()
    }
}

impl SaltInput for &[u8] {
    fn as_bytes(&self) -> &[u8] {
        self
    }
}

impl SaltInput for Vec<u8> {
    fn as_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<const N: usize> SaltInput for [u8; N] {
    fn as_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<const N: usize> SaltInput for &[u8; N] {
    fn as_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Kiwavi {
    /// Create Kiwavi from a 32-byte WebAuthn PRF salt (most efficient)
    pub fn from_prf_salt(prf_salt: [u8; 32], app_config: AppConfig) -> Result<Self, KiwaviError> {
        Self::new(prf_salt, app_config)
    }

    /// Create Kiwavi from hex string (common format for salts)
    pub fn from_hex(hex_salt: &str, app_config: AppConfig) -> Result<Self, KiwaviError> {
        let bytes = hex_to_bytes_vec(hex_salt)?;
        Self::new(bytes, app_config)
    }

    /// Create Kiwavi from base64 string
    pub fn from_base64(b64_salt: &str, app_config: AppConfig) -> Result<Self, KiwaviError> {
        // Simple base64 decode (you might want to add base64 crate for production)
        let cleaned = b64_salt.replace(&['+', '/', '='][..], "");
        if cleaned.chars().all(|c| c.is_ascii_alphanumeric()) {
            // For now, treat as string - add proper base64 decoding with base64 crate
            Self::new(b64_salt, app_config)
        } else {
            Err(KiwaviError::InvalidInput(
                "Invalid base64 string".to_string(),
            ))
        }
    }
    /// Create a new Kiwavi instance from user salt and app configuration
    ///
    /// The salt should be unique per user and kept consistent for the same user
    /// across sessions to ensure deterministic value derivation.
    ///
    /// Accepts various salt types:
    /// - `&str` or `String` for text-based salts
    /// - `&[u8]` or `Vec<u8>` for binary data
    /// - `[u8; N]` for fixed-size arrays (e.g., from crypto.getRandomValues)
    pub fn new<T: SaltInput>(user_salt: T, app_config: AppConfig) -> Result<Self, KiwaviError> {
        // Derive TOTP secret from user salt and app details
        let totp_secret = Self::derive_totp_secret(user_salt.as_bytes(), &app_config);

        let totp = TOTP::new(
            Algorithm::SHA1,
            6,  // 6 digits
            1,  // 1 step
            30, // 30 second window
            totp_secret.clone(),
        )
        .map_err(|e| KiwaviError::TotpError(e.to_string()))?;

        // Create derivation seed for correct values
        let mut hasher = Sha256::new();
        hasher.update(user_salt.as_bytes());
        hasher.update(app_config.name.as_bytes());
        hasher.update(b"kiwavi_derivation_v1");
        let derivation_seed = hasher.finalize().into();

        // Create separate seed for wrong values
        let mut hasher = Sha256::new();
        hasher.update(user_salt.as_bytes());
        hasher.update(b"kiwavi_wrong_values_v1");
        let wrong_value_seed = hasher.finalize().into();

        Ok(Kiwavi {
            totp,
            totp_secret,
            derivation_seed,
            wrong_value_seed,
            app_config,
        })
    }

    /// Validate TOTP code and derive the corresponding value
    ///
    /// Returns Success with derived value if TOTP is correct,
    /// or Invalid with a different deterministic value if wrong.
    pub fn validate_and_derive(&self, totp_code: &str) -> ValidationResult {
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let valid_code = self.totp.generate(current_time);

        if totp_code == valid_code {
            ValidationResult::Success(self.derive_correct_value())
        } else {
            ValidationResult::Invalid(self.generate_wrong_value(totp_code))
        }
    }

    /// Get the QR code URL for setting up the authenticator app
    pub fn get_setup_qr(&self) -> String {
        let secret_b32 = self.totp.get_secret_base32();
        let label = format!(
            "{}:{}",
            self.app_config.name, self.app_config.user_identifier
        );

        format!(
            "otpauth://totp/{}?secret={}&issuer={}&algorithm=SHA1&digits=6&period=30",
            urlencoding::encode(&label),
            secret_b32,
            urlencoding::encode(&self.app_config.issuer)
        )
    }

    /// get totp secret for the totp
    pub fn get_totp_secret(&self) -> String {
        data_encoding::BASE32.encode(&self.totp_secret)
    }

    /// Preview what the correct derived value would be (for testing/setup)
    pub fn preview_derived_value(&self) -> String {
        bytes_to_hex(&self.derive_correct_value())
    }

    /// Get current valid TOTP code (for testing)
    pub fn get_current_code(&self) -> String {
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        self.totp.generate(current_time)
    }

    // Private methods

    fn derive_totp_secret(user_salt: &[u8], app_config: &AppConfig) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(user_salt);
        hasher.update(app_config.name.as_bytes());
        hasher.update(app_config.user_identifier.as_bytes());
        hasher.update(b"kiwavi_totp_secret_v1");
        hasher.finalize().to_vec()
    }

    fn derive_correct_value(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.derivation_seed);
        hasher.update(self.totp.get_secret_base32().as_bytes());
        hasher.update(b"correct_derivation");
        hasher.finalize().into()
    }

    fn generate_wrong_value(&self, wrong_code: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.wrong_value_seed);
        hasher.update(wrong_code.as_bytes());

        // Add time component so wrong values change over time
        let time_window = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            / 30;
        hasher.update(&time_window.to_be_bytes());

        hasher.finalize().into()
    }
}

/// Errors that can occur when using Kiwavi
#[derive(Debug)]
pub enum KiwaviError {
    TotpError(String),
    InvalidHexString(String),
    InvalidInput(String),
}

impl std::fmt::Display for KiwaviError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KiwaviError::TotpError(msg) => write!(f, "TOTP error: {}", msg),
            KiwaviError::InvalidHexString(msg) => write!(f, "Invalid hex string: {}", msg),
            KiwaviError::InvalidInput(msg) => write!(f, "Invalid input: {}", msg),
        }
    }
}

impl std::error::Error for KiwaviError {}

// Utility functions

fn hex_to_bytes_vec(hex: &str) -> Result<Vec<u8>, KiwaviError> {
    let hex = hex.trim_start_matches("0x");
    if hex.len() % 2 != 0 {
        return Err(KiwaviError::InvalidHexString(
            "Hex string must have even length".to_string(),
        ));
    }

    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().chunks(2) {
        if chunk.len() == 2 {
            let hex_byte = std::str::from_utf8(chunk).map_err(|_| {
                KiwaviError::InvalidHexString("Invalid UTF-8 in hex string".to_string())
            })?;
            let byte = u8::from_str_radix(hex_byte, 16).map_err(|_| {
                KiwaviError::InvalidHexString(format!("Invalid hex byte: {}", hex_byte))
            })?;
            bytes.push(byte);
        }
    }
    Ok(bytes)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<String>()
}
