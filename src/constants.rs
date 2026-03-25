/// The command prefix character. Messages must start with this to be processed.
pub const PREFIX: char = '!';

/// The only Session account ID allowed to issue commands to this bot.
/// Format: "05" followed by 64 hex characters (66 chars total).
pub const ALLOWED_SENDER: &str = "05xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";

/// The target group's ed25519 public key as lowercase hex (64 chars = 32 bytes).
/// This is the group ID without the "03" prefix.
pub const GROUP_PUBKEY_HEX: &str = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";

/// The target group's ed25519 secret key as lowercase hex (128 chars = 64 bytes).
/// Only group admins possess this.
pub const GROUP_SECRET_HEX: &str = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
