//! Outbox idempotente de recibos para o composition root de referência.
//!
//! A emissão pode falhar antes de persistir; o retry com a mesma chave de
//! idempotência não duplica o recibo. O ledger de confirmação não emite recibo.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use auth_auy::{
    BoxFuture, IdempotencyKey, ReceiptBody, ReceiptError, ReceiptIssuer, SignedReceipt,
};

/// Outbox em memória com falha injetável para provar retry/crash sem duplicar.
pub struct ReceiptOutbox {
    issued: Mutex<BTreeMap<IdempotencyKey, SignedReceipt>>,
    fail_next: AtomicBool,
}

impl Default for ReceiptOutbox {
    fn default() -> Self {
        Self::new()
    }
}

impl ReceiptOutbox {
    /// Cria outbox vazia.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            issued: Mutex::new(BTreeMap::new()),
            fail_next: AtomicBool::new(false),
        }
    }

    /// Injeta uma falha de emissão na próxima chamada (crash antes de persistir).
    pub fn fail_next(&self) {
        self.fail_next.store(true, Ordering::SeqCst);
    }

    /// Quantidade de recibos distintos já persistidos.
    ///
    /// # Errors
    ///
    /// Devolve erro se o lock estiver envenenado.
    pub fn len(&self) -> Result<usize, ReceiptError> {
        self.issued
            .lock()
            .map(|map| map.len())
            .map_err(|_| outbox_error())
    }

    /// Se ainda não há recibo persistido.
    ///
    /// # Errors
    ///
    /// Devolve erro se o lock estiver envenenado.
    pub fn is_empty(&self) -> Result<bool, ReceiptError> {
        self.len().map(|len| len == 0)
    }

    /// Emite uma vez por `IdempotencyKey`; retry após falha reusa a mesma chave sem duplicar.
    ///
    /// # Errors
    ///
    /// Propaga erro redigido do emissor ou da falha injetada.
    pub fn issue_once<'a, I>(
        &'a self,
        issuer: &'a I,
        body: ReceiptBody,
    ) -> BoxFuture<'a, Result<SignedReceipt, ReceiptError>>
    where
        I: ReceiptIssuer + ?Sized,
    {
        Box::pin(async move {
            let key = body.idempotency_key().clone();
            {
                let issued = self.issued.lock().map_err(|_| outbox_error())?;
                if let Some(existing) = issued.get(&key) {
                    return Ok(existing.clone());
                }
            }
            if self.fail_next.swap(false, Ordering::SeqCst) {
                return Err(outbox_error());
            }
            let signed = issuer.issue(body).await?;
            let entry = {
                let mut issued = self.issued.lock().map_err(|_| outbox_error())?;
                let entry = issued.entry(key).or_insert_with(|| signed.clone()).clone();
                drop(issued);
                entry
            };
            Ok(entry)
        })
    }
}

const fn outbox_error() -> ReceiptError {
    ReceiptError::new(
        "receipt.outbox_unavailable",
        "emissão de recibo indisponível; repetir com a mesma chave",
        "cargo test -p auth-auy-harness receipt_outbox",
    )
    .retryable()
}
