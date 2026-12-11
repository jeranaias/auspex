# HSM / KMS integration plan

The auspex v0.x ships three independent key custody surfaces, all
on-disk by default. Federal production deployments require all
three behind a hardware key custodian (HSM / KMS / TPM-attested
KMS). This doc maps the current substrate to the v1 integration
shape, identifies the trust transitions, and locks the
abstraction so swapping in HSM-backed implementations doesn't
touch call sites.

## The three key surfaces

### 1. Audit chain HMAC keys (`audit.Registry`)

| Property | v0.x | v1 production |
|---|---|---|
| Algorithm | HMAC-SHA-256 | HMAC-SHA-256 |
| Key length | 32 bytes (256 bits) | 32 bytes |
| Storage | `<keydir>/<id>.hex`, mode 0600 | HSM-resident; opaque handle |
| Access | direct file read | PKCS#11 `C_SignInit(CKM_SHA256_HMAC)` + `C_Sign` |
| Lifecycle | generated on first `For()` | generated on engagement create via `C_GenerateKey` |
| Audit-trail entries | none | every `C_Sign` call logged by HSM |

**Interface seam:** `audit.Registry` (already shipped, PR 1.1).
`For(id)` returns `*audit.Writer`. The Writer in turn calls
`computeHMAC` on every `Append`. The clean v1 path: introduce a
new `*audit.HSMWriter` type that satisfies the same contract but
calls into PKCS#11 instead of `crypto/hmac`. The Registry
interface stays unchanged.

### 2. Evidence bundle encryption keys (`evidence.KeyRegistry`)

| Property | v0.x | v1 production |
|---|---|---|
| Algorithm | AES-256-GCM | AES-256-GCM |
| Key length | 32 bytes | 32 bytes |
| Storage | `<keydir>/<id>.hex`, mode 0600 | HSM-resident; never leaves hardware |
| Access | direct file read | PKCS#11 `C_EncryptInit(CKM_AES_GCM)` |
| Generation | `crypto/rand` at engagement create | `C_GenerateKey` at engagement create |

**Interface seam:** `evidence.KeyRegistry` (PR 1.4).
`Generate(id) (ref, error)` creates a key; `Resolve(ref) (key
bytes, error)` returns it. The v1 HSM-backed implementation
DELIBERATELY breaks the `Resolve` contract — instead of
returning bytes, it returns a wrapped session handle. Two
options:

- **Option A (cleaner architecturally):** new method
  `Sealer(ref) (Sealer, error)` where `Sealer` is an interface
  with `Seal(plaintext) (ciphertext, error)` and
  `Open(ciphertext) (plaintext, error)`. Keys stay inside the
  HSM; the wrapper code calls `Seal` / `Open` instead of doing
  AES-GCM itself. **Requires refactoring `wrapper.encryptBundleFiles`
  to use Sealer, not a key.**

- **Option B (back-compat):** `Resolve` continues to return
  bytes; the HSM-backed registry exports the key from the HSM
  per-call (export-protected by access policy). Legitimate
  for dev-grade HSMs; not acceptable for FIPS 140-3 Level 3+.

Recommended: ship Option A as `evidence.Sealer` interface
alongside the existing `Resolve`-based `KeyRegistry`. v0.x
continues to use bytes; v1 federal deployments use the Sealer
shape. Both implementations exist; deployment config picks one.

### 3. Operator + AO Ed25519 signing keys

| Property | v0.x | v1 production |
|---|---|---|
| Algorithm | Ed25519 | Ed25519 |
| Storage (private) | `*.priv.pem`, mode 0600 | HSM-resident |
| Operator-side use | sign engagement.signet.yaml at compile time | offline ceremony OR KMS sign API |
| AO-side use | sign amendments | hardware token (YubiKey / Nitrokey HSM) |

**Interface seam:** `policy.Sign` and `policy.SignAmendment` take
`ed25519.PrivateKey`. v1 federal needs a `policy.Signer` interface
with `Sign(message []byte) ([]byte, error)` so PKCS#11 / cloud-KMS
implementations slot in without touching call sites.

This refactor is queued for the v1 ATO push -- the v0.x
operator-side flow is interactive (operator runs
`auspex-policyc sign` on their workstation), so the
key-export-from-HSM path is acceptable IF the workstation is
hardened to the operator-hardening doc spec.

## Implementation sequence (v1)

1. **`evidence.MemoryKeyRegistry`** -- shipped in this PR. Proves
   the abstraction holds; CI uses it to run the encryption path
   without writing to disk.
2. **`evidence.Sealer` interface** -- defines the seal/open
   contract for HSM-backed keys. `evidence.LocalSealer` wraps
   the existing `KeyRegistry` for back-compat. Refactor
   `wrapper.encryptBundleFiles` to take `Sealer`, not a key.
3. **`evidence.PKCS11Sealer`** -- production. Loads a PKCS#11
   library (SoftHSM2 for dev, Thales / YubiHSM2 for production),
   opens a session per engagement, calls `C_EncryptInit` /
   `C_Encrypt`. Key never leaves the HSM.
4. **`audit.HSMRegistry`** -- new audit Registry implementation
   that uses HSM-side HMAC. Same `For(id) (*Writer, error)`
   shape but the Writer's HMAC calls hit the HSM.
5. **`policy.Signer` interface** -- replaces direct
   `ed25519.PrivateKey` use in `Sign` / `SignAmendment`.
6. **`policy.PKCS11Signer`** -- production AO ceremony tool.
7. **Cloud-KMS adapters** -- AWS KMS + Azure Key Vault + GCP KMS
   shims for hybrid-cloud deployments. Same Sealer / Signer
   interfaces; backend swap.

## Test substrate

* Unit tests use `MemoryKeyRegistry` (this PR) and the existing
  `DiskKeyRegistry` (PR 1.4) to exercise both shapes against a
  shared contract.
* Integration tests use `DiskKeyRegistry` against a temp dir.
* v1 stack adds SoftHSM2-based integration tests in CI under a
  separate workflow gated on a `cgo` runner image (PKCS#11
  dynamic libraries require cgo).

## Decision log

* **Why two interfaces** (`KeyRegistry` for v0.x byte-return AND
  `Sealer` for v1 HSM-resident)? Because the v0.x
  encrypt-pipeline calls `evidence.Encrypt(plaintext, key)`
  directly. To preserve back-compat, the byte-return interface
  has to stay. The Sealer is purely additive; deployments pick
  one or the other at startup.
* **Why not just always use Sealer?** Because Sealer adds a
  per-file IPC round-trip per encrypt call. For software-keys-
  on-disk deployments, that's wasted overhead. The dual-interface
  shape lets dev environments stay fast.
* **Why PKCS#11 over a vendor-specific SDK?** Federal customers
  run a heterogeneous mix of HSM vendors (Thales, Entrust,
  YubiHSM, AWS CloudHSM with PKCS#11 wire). PKCS#11 is the
  one common substrate. Cloud KMS adapters layer on top of
  PKCS#11 where the cloud vendor exposes it; otherwise they
  use vendor SDKs.
