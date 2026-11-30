//! Vault service encapsulating load/save operations, header reuse, and encryption parameters.
//! Serves as the core API for handlers/CLI/TUI while hiding persistence and crypto details.

use crate::cryptography::memlock::{lock_slice, unlock_slice};
use crate::cryptography::primitives::{
    decrypt_vault_with_key, default_params, encrypt_vault_with_key, parse_kevi_header, KeviHeader,
    KEY_LEN, SALT_LEN,
};
use crate::domain::VaultResult;
use crate::error::VaultError;
use crate::vault::models::{VaultData, VaultEntry};
use crate::vault::ports::{AcquiredKey, ByteStore, HeaderParams, KeyResolver, VaultCodec};
use kevi_core::otp::service::OtpVaultRepository;
use kevi_core::vault::service::{VaultDomainService, VaultRepository};
use ring::digest::{digest, Digest, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use secrecy::ExposeSecret;
use std::cell::Cell;
use std::sync::Arc;
use zeroize::Zeroize;

pub struct VaultService<
    StoreType = Arc<dyn ByteStore>,
    CodecType = Arc<dyn VaultCodec>,
    ResolverType = Arc<dyn KeyResolver>,
> where
    StoreType: ByteStore,
    CodecType: VaultCodec,
    ResolverType: KeyResolver,
{
    store: StoreType,
    codec: CodecType,
    key_resolver: ResolverType,
}

impl<StoreType, CodecType, ResolverType> VaultService<StoreType, CodecType, ResolverType>
where
    StoreType: ByteStore,
    CodecType: VaultCodec,
    ResolverType: KeyResolver,
{
    pub fn new(store: StoreType, codec: CodecType, key_resolver: ResolverType) -> Self {
        Self {
            store,
            codec,
            key_resolver,
        }
    }

    pub fn load(&self) -> VaultResult<VaultData> {
        let bytes = self.store.read()?;
        if bytes.is_empty() {
            return Ok(VaultData::default());
        }
        let (data, header, key) = self.authenticate(&bytes)?;
        self.key_resolver.publish(&header, &key);
        Ok(data)
    }

    pub(crate) fn begin_update(&self) -> VaultResult<VaultUpdate> {
        let (data, original) = match self.store.read_for_update()? {
            Some(bytes) => {
                let (data, header, key) = self.authenticate(&bytes)?;
                let original = AuthenticatedVault {
                    header,
                    key,
                    ciphertext: digest(&SHA256, &bytes),
                };
                (data, Some(original))
            }
            None => (VaultData::default(), None),
        };
        Ok(VaultUpdate { data, original })
    }

    pub(crate) fn commit_update(&self, update: &VaultUpdate) -> VaultResult<()> {
        self.commit(&update.data, update.original.as_ref())
    }

    pub(crate) fn remove_in_update(&self, update: VaultUpdate, label: &str) -> VaultResult<bool> {
        VaultDomainService::new(update.repository(self)).remove_entry(label)
    }

    fn authenticate(&self, bytes: &[u8]) -> VaultResult<(VaultData, KeviHeader, AcquiredKey)> {
        if !bytes.starts_with(b"KEVI") {
            return Err(VaultError::Message(
                "unsupported vault format: missing KEVI header (plaintext is not allowed)"
                    .to_string(),
            )
            .into());
        }
        let (header, _) = parse_kevi_header(bytes).map_err(VaultError::from)?;
        let key = self.key_resolver.acquire_for_header(&header)?;
        let plain = with_key(&key, |key| {
            decrypt_vault_with_key(bytes, key).map_err(|_| {
                VaultError::Message("Failed to decrypt vault (wrong key?)".into()).into()
            })
        })?;
        let data = self.codec.decode(&plain)?;
        Ok((data, header, key))
    }

    pub fn save(&self, data: &VaultData) -> VaultResult<()> {
        let update = self.begin_update()?;
        self.commit(data, update.original.as_ref())
    }

    fn commit(&self, data: &VaultData, original: Option<&AuthenticatedVault>) -> VaultResult<()> {
        let plain = self.codec.encode(data)?;
        if let Some(original) = original {
            // Confirm the bytes about to be replaced are the authenticated snapshot.
            // This is not a concurrency guarantee; the adapter still checks at write.
            let current = self.store.read_for_update()?;
            if !current.is_some_and(|bytes| {
                digest(&SHA256, &bytes).as_ref() == original.ciphertext.as_ref()
            }) {
                return Err(VaultError::Message(
                    "vault changed before save; retry the operation".into(),
                )
                .into());
            }
            let hdr = &original.header;
            let ct = with_key(&original.key, |key| {
                encrypt_vault_with_key(
                    &plain,
                    hdr.m_cost_kib,
                    hdr.t_cost,
                    hdr.p_lanes,
                    hdr.salt,
                    key,
                )
            })?;
            self.store.write(&ct)?;
            self.key_resolver.publish(hdr, &original.key);
            Ok(())
        } else {
            // New vault: generate params + salt, derive/cached key, encrypt and write
            let (m_cost_kib, t_cost, p_lanes) = default_params();
            let mut salt = [0u8; SALT_LEN];
            SystemRandom::new()
                .fill(&mut salt)
                .map_err(|_| VaultError::Message("failed to generate salt".to_string()))?;
            let params = HeaderParams {
                m_cost_kib,
                t_cost,
                p_lanes,
            };
            let acquired = self.key_resolver.acquire_for_new_vault(params, salt)?;
            let ct = with_key(&acquired, |key| {
                encrypt_vault_with_key(&plain, m_cost_kib, t_cost, p_lanes, salt, key)
            })?;
            self.store.write_new(&ct)?;
            let header = crate::session_management::lifecycle::header_for(params, salt);
            self.key_resolver.publish(&header, &acquired);
            Ok(())
        }
    }

    pub fn add_entry(&self, entry: VaultEntry) -> VaultResult<()> {
        let update = self.begin_update()?;
        VaultDomainService::new(update.repository(self)).add_entry(entry)
    }

    pub fn remove_entry(&self, label: &str) -> VaultResult<bool> {
        self.remove_in_update(self.begin_update()?, label)
    }
}

fn with_key<Output>(
    acquired: &AcquiredKey,
    use_key: impl FnOnce(&[u8; KEY_LEN]) -> VaultResult<Output>,
) -> VaultResult<Output> {
    let mut key: [u8; KEY_LEN] = acquired
        .derived
        .key
        .expose_secret()
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::Message("invalid derived key length".into()))?;
    let _ = lock_slice(&mut key);
    let result = use_key(&key);
    let _ = unlock_slice(&mut key);
    key.zeroize();
    result
}

struct AuthenticatedVault {
    header: KeviHeader,
    key: AcquiredKey,
    ciphertext: Digest,
}

/// Owned by one mutation, including any confirmation prompt. Dropping it never publishes.
pub(crate) struct VaultUpdate {
    pub(crate) data: VaultData,
    original: Option<AuthenticatedVault>,
}

impl VaultUpdate {
    pub(crate) fn repository<
        StoreType: ByteStore,
        CodecType: VaultCodec,
        ResolverType: KeyResolver,
    >(
        self,
        service: &VaultService<StoreType, CodecType, ResolverType>,
    ) -> UpdateRepository<'_, StoreType, CodecType, ResolverType> {
        UpdateRepository {
            service,
            data: Cell::new(Some(self.data)),
            original: self.original,
        }
    }
}

pub(crate) struct UpdateRepository<'service, StoreType, CodecType, ResolverType>
where
    StoreType: ByteStore,
    CodecType: VaultCodec,
    ResolverType: KeyResolver,
{
    service: &'service VaultService<StoreType, CodecType, ResolverType>,
    data: Cell<Option<VaultData>>,
    original: Option<AuthenticatedVault>,
}

impl<'service, StoreType, CodecType, ResolverType> VaultRepository
    for UpdateRepository<'service, StoreType, CodecType, ResolverType>
where
    StoreType: ByteStore,
    CodecType: VaultCodec,
    ResolverType: KeyResolver,
{
    type Error = crate::error::KeviError;

    fn load(&self) -> VaultResult<VaultData> {
        self.data
            .take()
            .ok_or_else(|| crate::error::KeviError::vault("mutation already loaded"))
    }

    fn save(&self, data: &VaultData) -> VaultResult<()> {
        self.service.commit(data, self.original.as_ref())
    }
}

impl<StoreType: ByteStore, CodecType: VaultCodec, ResolverType: KeyResolver> OtpVaultRepository
    for UpdateRepository<'_, StoreType, CodecType, ResolverType>
{
    type Error = crate::error::KeviError;

    fn load(&self) -> VaultResult<VaultData> {
        VaultRepository::load(self)
    }

    fn save(&self, data: &VaultData) -> VaultResult<()> {
        VaultRepository::save(self, data)
    }
}
