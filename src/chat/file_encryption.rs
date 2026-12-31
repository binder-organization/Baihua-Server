use super::managed::{ObjectContext, VaultTransit, WrappedDataKey, integrity_failure};
use crate::common::error::ErrorResponse;
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use std::io;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

const HEADER_BYTES: usize = 40;
const TAG_BYTES: usize = 16;
const SEGMENT_BYTES: usize = 64 * 1024;

pub(super) fn storage_size(plaintext: u64) -> u64 {
    let segments = (plaintext + HEADER_BYTES as u64).div_ceil((SEGMENT_BYTES - TAG_BYTES) as u64);
    plaintext + HEADER_BYTES as u64 + segments * TAG_BYTES as u64
}

fn segment_capacity(sequence: u32) -> usize {
    SEGMENT_BYTES - TAG_BYTES - if sequence == 0 { HEADER_BYTES } else { 0 }
}

struct SegmentCipher {
    key: LessSafeKey,
    prefix: [u8; 7],
}

impl SegmentCipher {
    // Match the Tink AES-GCM-HKDF Streaming format so each ciphertext segment can be verified independently.
    fn from_header(
        input_key: &[u8],
        header: &[u8; HEADER_BYTES],
        context: ObjectContext,
    ) -> Result<Self, ErrorResponse> {
        if header[0] != HEADER_BYTES as u8 {
            return Err(integrity_failure());
        }
        let associated_data = context.associated_data();
        let parts = [associated_data.as_slice()];
        let extracted = Salt::new(HKDF_SHA256, &header[1..33]).extract(input_key);
        let mut derived = Zeroizing::new([0_u8; 32]);
        extracted
            .expand(&parts, HKDF_SHA256)
            .map_err(|_| integrity_failure())?
            .fill(&mut *derived)
            .map_err(|_| integrity_failure())?;
        let key = UnboundKey::new(&AES_256_GCM, &*derived).map_err(|_| integrity_failure())?;
        let prefix = header[33..].try_into().map_err(|_| integrity_failure())?;
        Ok(Self {
            key: LessSafeKey::new(key),
            prefix,
        })
    }

    fn nonce(&self, sequence: u32, final_segment: bool) -> Nonce {
        let mut nonce = [0_u8; 12];
        nonce[..7].copy_from_slice(&self.prefix);
        nonce[7..11].copy_from_slice(&sequence.to_be_bytes());
        nonce[11] = u8::from(final_segment);
        Nonce::assume_unique_for_key(nonce)
    }
}

pub(super) struct SealingFile {
    cipher: SegmentCipher,
    buffer: Zeroizing<Vec<u8>>,
    sequence: u32,
    wrapped_key: WrappedDataKey,
}

impl SealingFile {
    pub(super) async fn start(
        file: &mut File,
        vault: &VaultTransit,
        context: ObjectContext,
    ) -> Result<Self, ErrorResponse> {
        let (key, wrapped_key) = vault.create_data_key(context).await?;
        let mut header = [0_u8; HEADER_BYTES];
        aws_lc_rs::rand::fill(&mut header[1..]).map_err(|_| integrity_failure())?;
        header[0] = HEADER_BYTES as u8;
        let cipher = SegmentCipher::from_header(&key, &header, context)?;
        file.write_all(&header).await.map_err(storage_error)?;
        Ok(Self {
            cipher,
            buffer: Zeroizing::new(Vec::with_capacity(SEGMENT_BYTES)),
            sequence: 0,
            wrapped_key,
        })
    }

    pub(super) async fn write(
        &mut self,
        file: &mut File,
        mut plaintext: &[u8],
    ) -> Result<(), ErrorResponse> {
        while !plaintext.is_empty() {
            let capacity = segment_capacity(self.sequence) - self.buffer.len();
            if capacity == 0 {
                self.write_segment(file, false).await?;
                self.sequence = self.sequence.checked_add(1).ok_or_else(integrity_failure)?;
            } else {
                let length = plaintext.len().min(capacity);
                self.buffer.extend_from_slice(&plaintext[..length]);
                plaintext = &plaintext[length..];
            }
        }
        Ok(())
    }

    async fn write_segment(
        &mut self,
        file: &mut File,
        final_segment: bool,
    ) -> Result<(), ErrorResponse> {
        let nonce = self.cipher.nonce(self.sequence, final_segment);
        self.cipher
            .key
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut *self.buffer)
            .map_err(|_| integrity_failure())?;
        file.write_all(&self.buffer).await.map_err(storage_error)?;
        self.buffer.zeroize();
        Ok(())
    }

    pub(super) async fn finish(mut self, file: &mut File) -> Result<WrappedDataKey, ErrorResponse> {
        self.write_segment(file, true).await?;
        Ok(self.wrapped_key)
    }
}

pub(super) struct OpeningFile {
    file: File,
    cipher: SegmentCipher,
    remaining: u64,
    sequence: u32,
    skip: usize,
}

impl OpeningFile {
    pub(super) async fn start(
        mut file: File,
        vault: &VaultTransit,
        context: ObjectContext,
        wrapped_key: &WrappedDataKey,
        plaintext_bytes: u64,
    ) -> Result<Self, ErrorResponse> {
        let metadata = file.metadata().await.map_err(storage_error)?;
        if metadata.len() != storage_size(plaintext_bytes) {
            return Err(integrity_failure());
        }
        let mut header = [0_u8; HEADER_BYTES];
        file.read_exact(&mut header).await.map_err(storage_error)?;
        let input_key = vault.open_data_key(context, wrapped_key).await?;
        let cipher = SegmentCipher::from_header(&input_key, &header, context)?;
        Ok(Self {
            file,
            cipher,
            remaining: plaintext_bytes,
            sequence: 0,
            skip: 0,
        })
    }

    pub(super) async fn seek(&mut self, offset: u64) -> io::Result<()> {
        if offset >= self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid attachment offset.",
            ));
        }
        let first_capacity = segment_capacity(0) as u64;
        let later_capacity = segment_capacity(1) as u64;
        let (sequence, segment_start, ciphertext_start) = if offset < first_capacity {
            (0, 0, HEADER_BYTES as u64)
        } else {
            let sequence = (offset - first_capacity) / later_capacity + 1;
            (
                sequence,
                first_capacity + (sequence - 1) * later_capacity,
                sequence * SEGMENT_BYTES as u64,
            )
        };
        self.sequence = u32::try_from(sequence).map_err(io::Error::other)?;
        self.remaining -= segment_start;
        self.skip = (offset - segment_start) as usize;
        self.file
            .seek(io::SeekFrom::Start(ciphertext_start))
            .await?;
        Ok(())
    }

    pub(super) async fn read(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let length = self.remaining.min(segment_capacity(self.sequence) as u64) as usize;
        let final_segment = self.remaining == length as u64;
        let mut bytes = vec![0_u8; length + TAG_BYTES];
        self.file.read_exact(&mut bytes).await?;
        let nonce = self.cipher.nonce(self.sequence, final_segment);
        self.cipher
            .key
            .open_in_place(nonce, Aad::empty(), &mut bytes)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Attachment authentication failed.",
                )
            })?;
        self.remaining -= length as u64;
        if !final_segment {
            self.sequence = self.sequence.checked_add(1).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Attachment sequence exhausted.")
            })?;
        }
        bytes.truncate(length);
        if self.skip != 0 {
            bytes.drain(..self.skip);
            self.skip = 0;
        }
        Ok(Some(bytes))
    }
}

pub(super) fn storage_error(error: io::Error) -> ErrorResponse {
    ErrorResponse::InternalError(format!(
        "Managed attachment storage failed: {}.",
        error.kind()
    ))
}
