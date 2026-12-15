# Secure Boot Templates

Template Configuration files for building the Secure Boot Defaults.
These files are EFI Signature lists and are signed when secure boot updates are required to occur.

These files are the templates that will generate the EFI Signature Lists for the UEFI Secure Boot
following https://uefi.org/specs/UEFI/2.9_A/32_Secure_Boot_and_Driver_Signing.html#signature-database

## Technical information

The Signature Lists are used to store the signature database in UEFI. V1
entries have a `SignatureOwner` GUID. While the GUID is not required to be
unique, the Microsoft HLK test will fail if the GUID overlaps with the
Microsoft GUID. It is recommended to use your own GUID for the
`SignatureOwner`. UEFI 2.12 V2 entries omit `SignatureOwner`.

### Choose the certificate format

The configuration files use TOML. Set `certificate_format` on each `.crt`
or `.der` file entry to choose how that certificate is enrolled:

| `certificate_format` | Contents |
| --- | --- |
| `"x509"` | Full X.509 certificate (V1 unless `signature_list_version = 2`) |
| `"tbs-v1"` | V1 TBS hash, with an owner and a zero time field |
| `"tbs-v2"` | V2 TBS hash, without an owner or time field |

```toml
[[db.files]]
path = "PreSignedObjects/DB/Certificates/windows uefi ca 2023.der"
certificate_format = "tbs-v2"
tbs_hash = "sha256"
```

TBS formats default to SHA-256; set `tbs_hash` to choose another supported
algorithm. V1 formats should also specify `signature_owner`.
The selector applies only to its file entry, so selecting TBS for db does
not change PK, KEK, or dbx. Firmware must support the selected format.

Existing templates without `certificate_format` keep their behavior:
full V1 X.509 by default, or TBS when `tbs_hash` is set. The existing
`tbs_hash` and `signature_list_version` options remain supported.
An explicit `"x509"` cannot be combined with `tbs_hash`, and an explicit
TBS format cannot specify a conflicting `signature_list_version`.

Set `signature_list_version = 2` on a certificate entry without `tbs_hash` to
emit an `EFI_CERT_V2_X509_GUID` list containing the DER-encoded certificate:

```toml
[[DefaultDb.files]]
path = "PreSignedObjects/DB/Certificates/Example.der"
signature_list_version = 2
```

To place an X.509 certificate's TBSCertificate hash in a database, add
`tbs_hash` to that certificate's file entry. Supported values are `sha256`,
`sha384`, `sha512`, and `sm3`:

```toml
[[DefaultDb.files]]
path = "PreSignedObjects/DB/Certificates/Example.der"
signature_owner = "00000000-0000-0000-0000-000000000000"
tbs_hash = "sha512"
```

This emits the V1 `EFI_CERT_X509_SHA*` form, including `SignatureOwner` and a
zero `TimeOfRevocation`. In **db**, this time field is unused and is emitted
as all zeros; it is not a certificate expiration or enrollment timestamp.
In **dbx**, it is a revocation cutoff, where zero means revoked at all times.
The db configuration TCG event includes these bytes as part of the complete
variable contents; the authority event in the validated firmware instead
contains the owner followed by the full certificate, without this field.

Set `signature_list_version = 2` to emit the UEFI 2.12
`EFI_CERT_V2_X509_SHA*` form. V2 entries contain only the digest and therefore
do not require a `signature_owner`:

```toml
[[DefaultDb.files]]
path = "PreSignedObjects/DB/Certificates/Example.der"
tbs_hash = "sha512"
signature_list_version = 2
```

JSON image-hash files support SHA-256, SHA-384, SHA-512, and SM3. Setting
`signature_list_version = 2` on a JSON file entry emits the corresponding
`EFI_CERT_V2_SHA*` or `EFI_CERT_V2_SM3_GUID` list without a
`SignatureOwner`. The same option emits `EFI_CERT_V2_SHA256_GUID` for the
SHA-256 hashes in a CSV revocation list.

Together, these options support every UEFI 2.12 V2 signature type:

| Payload | Signature types |
| --- | --- |
| Raw hash | `EFI_CERT_V2_SHA256_GUID`, `EFI_CERT_V2_SHA384_GUID`, `EFI_CERT_V2_SHA512_GUID`, `EFI_CERT_V2_SM3_GUID` |
| X.509 certificate | `EFI_CERT_V2_X509_GUID` |
| X.509 TBSCertificate hash | `EFI_CERT_V2_X509_SHA256_GUID`, `EFI_CERT_V2_X509_SHA384_GUID`, `EFI_CERT_V2_X509_SHA512_GUID`, `EFI_CERT_V2_X509_SM3_GUID` |

```c
  #pragma pack(1)

  typedef struct _EFI_SIGNATURE_DATA {
    EFI_GUID                 SignatureOwner;
    UINT8                    SignatureData [_];
  }   EFI_SIGNATURE_DATA;

  typedef struct _EFI_SIGNATURE_V2_DATA {
    UINT8                    SignatureData [_];
  }   EFI_SIGNATURE_V2_DATA;

  typedef struct _EFI_CERT_X509_SHA256 {
    UINT8                    ToBeSignedHash[32];
    EFI_TIME                 TimeOfRevocation; // Unused in db (zero); revocation cutoff in dbx.
  }   EFI_CERT_X509_SHA256;

  typedef struct _EFI_SIGNATURE_LIST {
    EFI_GUID                 SignatureType;
    UINT32                   SignatureListSize;
    UINT32                   SignatureHeaderSize;
    UINT32                   SignatureSize;
  //   UINT8                 SignatureHeader [SignatureHeaderSize];
  //   EFI_SIGNATURE_DATA    Signatures [__][SignatureSize];
  }   EFI_SIGNATURE_LIST;
  #pragma pack()
```

Each Variable may contain multiple EFI_SIGNATURE_LISTs, each with a different SignatureType.
Following is the structure of a EFI Signature List:
```txt
                             ---┌─────────────────────────┐
                            /   │  SIGNATURE LIST HEADER  │
                           /    │                         │
 ┌───────────────┐        /     │                         │
 │   SIGNATURE   │       /      ├─────────────────────────┤
 │     LIST #0   │      /       │    SIGNATURE HEADER     │
 │               │     /        │                         │
 │               │    /         ├─────────────────────────┤
 ├───────────────┤   /          │     SIGNATURE #0        │
 │   SIGNATURE   │  /           │                         │
 │     LIST #1   │ /            ├─────────────────────────┤
 ├───────────────┤/             │     SIGNATURE #1        │
 │   SIGNATURE   │              │                         │
 │     LIST #2   │              ├─────────────────────────┤
 │               │              │                         │
 │               │              │                         │
 │               │              │                         │
 │               │              │                         │
 │               │              │                         │
 │               │              ├─────────────────────────┤
 │               │              │     SIGNATURE #N        │
 └───────────────┘\             │                         │
                   \____________└─────────────────────────┘
```

## Lab-only Microsoft 2023 TBS-hash payloads

The [V1](Tests/Microsoft2023TbsSha256V1.toml) and
[V2](Tests/Microsoft2023TbsSha256V2.toml) test templates generate complete
lab bundles for **independent db and KEK experiments**, not production defaults:

* `PK.bin`: the standard shared Microsoft platform certificate, as a V1
  full-certificate ESL in both profiles.
* `db.bin`: only the SHA-256 TBSCertificate hash of Windows UEFI CA 2023.
* `KEK.bin`: only the SHA-256 TBSCertificate hash of Microsoft Corporation
  KEK 2K CA 2023. The Windows boot CA is not an update-authorizing KEK.
* `dbx.bin`: the standard architecture-specific Microsoft revocations from
  this checkout, using the same V1 encoding as the production templates.

Neither test db nor test KEK includes a full certificate or image hash.
This intentionally prevents a full-certificate fallback from masking the
TBS path. Do not mix the V1 and V2 outputs in one variable during a test.
The release workflow does not build these test templates.

The included PK is **not your target's original PK**, and the included dbx
is **not a backup of your target's revocations**. For the isolated trials
below, retain the original PK and dbx instead of installing these reference
files. Never replace a target's newer dbx with this checkout's older data.
Installing the shared PK also does not give you its private signing key.

From the repository root, using the existing Python requirements:

```powershell
python scripts\secure_boot_default_keys.py --keystore Templates\Tests\Microsoft2023TbsSha256V1.toml -o Artifacts\TbsTests
python scripts\secure_boot_default_keys.py --keystore Templates\Tests\Microsoft2023TbsSha256V2.toml -o Artifacts\TbsTests
```

For example, the raw x64 payloads are under
`Artifacts\TbsTests\X64\Microsoft2023TbsSha256V1\Firmware`.
PK, db, and KEK are identical across architectures; dbx is architecture-specific.

| db/KEK encoding | Signature type | Bytes per TBS payload |
| --- | --- | --- |
| V1 | `EFI_CERT_X509_SHA256_GUID` (`3bd2a492-96c0-4079-b420-fcf98ef103ed`) | 92 |
| V2 | `EFI_CERT_V2_X509_SHA256_GUID` (`af4d21cd-7627-4b81-9e96-d4f3bbc3fae9`) | 60 |

V1 contains an owner, the digest, and a zero `EFI_TIME`; V2 contains just
the digest after the signature-list header. These are certificate TBS
hashes, not whole-certificate or Authenticode image hashes.

### Enroll one test variable from Windows

**Use only a recoverable lab machine.** Hash-only db can prevent Windows,
recovery tools, and required option ROMs from loading. Hash-only KEK can
prevent future db/dbx updates. Have tested firmware-level key restoration,
the original keys, bootable recovery media, and any disk-encryption
recovery material available before starting. Do not change a production
machine or the build host.

1. First confirm that the original keys boot the exact Windows image being
   tested. For the db trial, the boot manager must chain to **Windows UEFI
   CA 2023**; a 2011-only signature is not sufficient. Firmware must support
   the chosen TBS allow-list type and recover the matching certificate from
   the image's Authenticode signature. A valid ESL alone proves neither.

   For Validation OS, check the signer of the boot manager actually selected
   on the guest's EFI System Partition, not just the OS version. Media can
   deploy a 2011-signed boot manager even when a 2023-signed
   `Windows\Boot\EFI_EX\bootmgfw_EX.efi` is also present. Keep the original
   boot files recoverable when preparing the disposable test image.

2. In elevated Windows PowerShell, save the original variables to a **new**
   backup directory, then copy that directory off the target:

   ```powershell
   $ErrorActionPreference = 'Stop'
   $backup = New-Item -ItemType Directory -Path .\OriginalSecureBootKeys
   foreach ($name in @('PK', 'KEK', 'db', 'dbx')) {
       [IO.File]::WriteAllBytes(
           (Join-Path $backup.FullName "$name.bin"),
           (Get-SecureBootUEFI -Name $name).Bytes)
   }
   ```

3. Use the approved physical firmware procedure to enter **Setup Mode**
   while preserving KEK, db, and dbx (typically clear only PK). Merely
   disabling Secure Boot is not Setup Mode. If the platform cannot do
   this or cannot restore its original keys, stop.
4. Back in elevated Windows PowerShell, select **one** variable and one
   encoding. The following replaces db; for a separate KEK trial, set
   `$name = 'KEK'` and select `KEK.bin`. Use the raw **Firmware** file,
   not the Imaging file: `Set-SecureBootUEFI` constructs the authentication
   descriptor itself.

   ```powershell
   $ErrorActionPreference = 'Stop'
   $name = 'db'
   $payload = Resolve-Path .\Artifacts\TbsTests\X64\Microsoft2023TbsSha256V1\Firmware\db.bin
   if ((Get-SecureBootUEFI -Name SetupMode).Bytes[0] -ne 1) {
       throw 'Unsigned test enrollment requires SetupMode=1.'
   }
   Set-SecureBootUEFI -Name $name -ContentFilePath $payload.Path `
       -Time ([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')) -ErrorAction Stop
   $expected = [IO.File]::ReadAllBytes($payload.Path)
   $actual = (Get-SecureBootUEFI -Name $name).Bytes
   if ([Convert]::ToBase64String($actual) -cne [Convert]::ToBase64String($expected)) {
       throw 'Firmware readback differs from the selected test payload.'
   }
   ```

   Do not use `-AppendWrite`: leaving the original certificate would
   invalidate the hash-only trust test. If enrollment fails, do not
   re-enable enforcement with a partially configured test profile;
   restore the original keys through the tested recovery procedure.
5. Restore the **original PK** through the platform's approved enrollment
   procedure, re-enable enforcement, and reboot. Do not substitute the
   repository's shared PK or erase dbx. Confirm `Confirm-SecureBootUEFI`
   returns true and re-read the tested variable to check exact bytes.
   Verify that the other variables still match the original backups.

These are **unsigned** test contents. The Imaging outputs also have no
authorizing signature. Neither can update a locked User Mode system
without a correctly signed authenticated update. A db update requires
authorization by an enrolled KEK or PK; a KEK update requires the PK.
Possessing the public Microsoft certificates does not provide their
private signing keys.

### Interpret and recover each experiment

* **db trial:** retain the original KEK and dbx. With enforcement enabled,
  boot the exact known-good, non-revoked, 2023-signed Windows boot manager.
  Success is evidence of this image's TBS trust path only after checking
  the exact hash-only db and unchanged revocations. Windows loading while
  Secure Boot is off is not a pass. Existing dbx revocations still apply.
* **KEK trial:** restore the original db first. Readback proves enrollment,
  **not** that the hash can authorize an update. Functional validation
  requires a properly signed db/dbx update whose signer chains to the
  selected Microsoft KEK CA, includes the matching anchor, and meets the
  target's authentication/timestamp rules. Booting Windows does not
  exercise KEK authorization. Some firmware accepts these entries but
  only uses full X.509 KEKs for update verification.
* Restore the original tested variable and original PK using the tested
  physical/Setup Mode recovery procedure. Check all four variables and
  normal Secure Boot before starting the other encoding or variable.
  These templates do not install keys, edit the ESP, or modify Windows.

## Helpful commands

* Powershell
  * Use the following command to compute the SHA1 hash of a file:
    > Get-FileHash -Algorithm SHA1 `<file>`
* Bash
  * Use the following command to compute the SHA1 hash of a file:
    > sha1sum `<file>`
