//! What the FIDO app keeps on the device (Tiffin `docs/fido.md`): one config record (the PIN
//! and the credential generation) and one record per discoverable credential (passkey). The
//! app supplies the records through [`Store`] (the key service's sealed app data).

/// Records on the device, by id.
pub trait Store {
    /// `Ok(None)`: no such record.
    fn read(&mut self, id: u16) -> Result<Option<Vec<u8>>, StoreError>;
    /// All or nothing.
    fn write(&mut self, id: u16, data: &[u8]) -> Result<(), StoreError>;
    /// Deleting a missing record is fine.
    fn delete(&mut self, id: u16) -> Result<(), StoreError>;
    fn list(&mut self) -> Result<Vec<u16>, StoreError>;
    /// Records that can still be added.
    fn room(&mut self) -> usize;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    Full,
    Failed,
}

pub const CONFIG_ID: u16 = 0;
pub const MAX_PIN_RETRIES: u8 = 8;

/// The PIN and the credential generation (bumped by reset: credential ids of older
/// generations stop working, discoverable or not).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// LEFT(SHA-256(PIN), 16)
    pub pin_hash: Option<[u8; 16]>,
    pub retries: u8,
    pub generation: u32,
}

impl Default for Config {
    fn default() -> Self { Config { pin_hash: None, retries: MAX_PIN_RETRIES, generation: 0 } }
}

impl Config {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![1, self.pin_hash.is_some() as u8, self.retries, 0];
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.pin_hash.unwrap_or([0; 16]));
        out
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != 24 || b[0] != 1 || b[1] > 1 || b[2] > MAX_PIN_RETRIES {
            return None;
        }
        Some(Config {
            pin_hash: (b[1] == 1).then(|| b[8..24].try_into().unwrap()),
            retries: b[2],
            generation: u32::from_le_bytes(b[4..8].try_into().unwrap()),
        })
    }
}

/// Stored lengths (CTAP 2.1 lets an authenticator truncate user names to 64 bytes).
pub const MAX_RP_ID: usize = 128;
pub const MAX_USER_ID: usize = 64;
pub const MAX_NAME: usize = 64;

/// A discoverable credential. Its key is the key service's, from `nonce` (as for every
/// credential); the record adds what discovery and credential management need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub nonce: [u8; 32],
    pub rp_hash: [u8; 32],
    /// Order of creation (newest first in discovery).
    pub created: u32,
    /// Possibly truncated (the hash is the real one).
    pub rp_id: String,
    pub user_id: Vec<u8>,
    pub user_name: Option<String>,
    pub display_name: Option<String>,
}

/// At most `max` bytes of `s`, cut at a character boundary.
pub fn truncate(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

impl Credential {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![1];
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.rp_hash);
        out.extend_from_slice(&self.created.to_le_bytes());
        let flags = self.user_name.is_some() as u8 | (self.display_name.is_some() as u8) << 1;
        out.push(flags);
        for f in [
            self.rp_id.as_bytes(),
            &self.user_id,
            self.user_name.as_deref().unwrap_or("").as_bytes(),
            self.display_name.as_deref().unwrap_or("").as_bytes(),
        ] {
            out.push(f.len() as u8);
            out.extend_from_slice(f);
        }
        out
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 70 || b[0] != 1 {
            return None;
        }
        let nonce = b[1..33].try_into().unwrap();
        let rp_hash = b[33..65].try_into().unwrap();
        let created = u32::from_le_bytes(b[65..69].try_into().unwrap());
        let flags = b[69];
        let mut pos = 70;
        let mut field = |max: usize| -> Option<&[u8]> {
            let n = *b.get(pos)? as usize;
            let f = b.get(pos + 1..pos + 1 + n)?;
            pos += 1 + n;
            (n <= max).then_some(f)
        };
        let rp_id = String::from_utf8(field(MAX_RP_ID)?.to_vec()).ok()?;
        let user_id = field(MAX_USER_ID)?.to_vec();
        let name = String::from_utf8(field(MAX_NAME)?.to_vec()).ok()?;
        let display = String::from_utf8(field(MAX_NAME)?.to_vec()).ok()?;
        if pos != b.len() {
            return None;
        }
        Some(Credential {
            nonce,
            rp_hash,
            created,
            rp_id,
            user_id,
            user_name: (flags & 1 != 0).then_some(name),
            display_name: (flags & 2 != 0).then_some(display),
        })
    }
}

/// A [`Store`] in memory, for tests and the simulator.
#[derive(Default)]
pub struct MemStore {
    pub records: std::collections::BTreeMap<u16, Vec<u8>>,
    pub capacity: usize,
}

impl MemStore {
    pub fn new(capacity: usize) -> Self { MemStore { records: Default::default(), capacity } }
}

impl Store for MemStore {
    fn read(&mut self, id: u16) -> Result<Option<Vec<u8>>, StoreError> { Ok(self.records.get(&id).cloned()) }
    fn write(&mut self, id: u16, data: &[u8]) -> Result<(), StoreError> {
        if !self.records.contains_key(&id) && self.records.len() >= self.capacity {
            return Err(StoreError::Full);
        }
        self.records.insert(id, data.to_vec());
        Ok(())
    }
    fn delete(&mut self, id: u16) -> Result<(), StoreError> {
        self.records.remove(&id);
        Ok(())
    }
    fn list(&mut self) -> Result<Vec<u16>, StoreError> { Ok(self.records.keys().copied().collect()) }
    fn room(&mut self) -> usize { self.capacity.saturating_sub(self.records.len()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let c = Config { pin_hash: Some([3; 16]), retries: 5, generation: 9 };
        assert_eq!(Config::decode(&c.encode()), Some(c));
        assert_eq!(Config::decode(&Config::default().encode()), Some(Config::default()));
        assert_eq!(Config::decode(&[1; 23]), None);

        let mut cred = Credential {
            nonce: [1; 32],
            rp_hash: [2; 32],
            created: 7,
            rp_id: "example.com".into(),
            user_id: vec![9; 64],
            user_name: Some("ada@example.com".into()),
            display_name: None,
        };
        assert_eq!(Credential::decode(&cred.encode()), Some(cred.clone()));
        cred.display_name = Some("Ada".into());
        cred.user_name = None;
        assert_eq!(Credential::decode(&cred.encode()), Some(cred.clone()));
        let longest = Credential {
            rp_id: "r".repeat(MAX_RP_ID),
            user_name: Some("n".repeat(MAX_NAME)),
            display_name: Some("d".repeat(MAX_NAME)),
            ..cred.clone()
        };
        // fits a device record (432 bytes)
        assert!(longest.encode().len() <= 432, "{}", longest.encode().len());
        let mut b = cred.encode();
        b.push(0);
        assert_eq!(Credential::decode(&b), None);
        assert_eq!(truncate("aé", 2), "a");
        assert_eq!(truncate("abc", 5), "abc");
    }
}
