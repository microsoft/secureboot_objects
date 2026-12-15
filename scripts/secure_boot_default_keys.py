# @file
#
# Copyright (c) Microsoft Corporation.
# SPDX-License-Identifier: BSD-2-Clause-Patent
##
"""A command line script used to build the authenticated variable structures for Secureboot."""

import base64
import csv
import datetime
import hashlib
import io
import json
import logging
import os
import pathlib
import struct
import uuid
from pathlib import Path
from tempfile import TemporaryFile
from typing import Optional, Union

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from edk2toollib.uefi.authenticated_variables_structure_support import (
    EfiSignatureDataEfiCertX509,
    EfiSignatureDataFactory,
    EfiSignatureList,
    EfiTime,
)
from edk2toollib.uefi.wincert import WinCertUefiGuid

# Random UUID used as the signature owner if none is provided.
INSTANCE_SIGNATURE_OWNER = str(uuid.uuid4())

ARCH_MAP = {"64-bit": "x64", "32-bit": "ia32", "32-bit ARM": "arm", "64-bit ARM": "aarch64"}

X509_TBS_HASH_GUIDS = {
    "sha256": uuid.UUID("3bd2a492-96c0-4079-b420-fcf98ef103ed"),
    "sha384": uuid.UUID("7076876e-80c2-4ee6-aad2-28b349a6865b"),
    "sha512": uuid.UUID("446dbf63-2502-4cda-bcfa-2465d2b0fe9d"),
    "sm3": uuid.UUID("60d807e5-10b4-49a9-9331-e40437888d37"),
}

X509_TBS_HASH_V2_GUIDS = {
    "sha256": uuid.UUID("af4d21cd-7627-4b81-9e96-d4f3bbc3fae9"),
    "sha384": uuid.UUID("78860e15-f2eb-4d16-8156-231518fb7688"),
    "sha512": uuid.UUID("4d46147a-fa79-43a9-8836-00341c708a70"),
    "sm3": uuid.UUID("a3a48dce-8de4-4634-9194-95bf8d7442bc"),
}

HASH_GUIDS = {
    "sha256": uuid.UUID("c1c41626-504c-4092-aca9-41f936934328"),
    "sha384": uuid.UUID("ff3e5307-9fd0-48c9-85f1-8ad56c701e01"),
    "sha512": uuid.UUID("093e0fae-a6c4-4f50-9f1b-d41e2b89c19a"),
    "sm3": uuid.UUID("57347f87-7a9b-403a-b93c-dc4afb7a0ebc"),
}

HASH_V2_GUIDS = {
    "sha256": uuid.UUID("65325437-ca92-441e-943d-4e003faeda97"),
    "sha384": uuid.UUID("45db3553-f9a6-4026-8e48-eb1e4b07185c"),
    "sha512": uuid.UUID("d2291d97-f066-4abf-9c57-6363e5fd6903"),
    "sm3": uuid.UUID("ee4df27a-deca-4312-a3ae-65f8a1d8f992"),
}

X509_V2_GUID = uuid.UUID("79518039-4715-4393-bdf8-d8e3c67fbac7")

FIRMWARE_INFORMATION = (pathlib.Path(__file__).parent / "information" / "firmware_defaults_information.md").read_text()
IMAGING_INFORMATION = (pathlib.Path(__file__).parent / "information" / "imaging_binaries_information.md").read_text()
LICENSE = (pathlib.Path(__file__).parent.parent / "License.txt").read_text()


def _is_pem_encoded(certificate_data: Union[str, bytes]) -> bool:
    """This function is used to check if a certificate is pem encoded (base64 encoded).

    Args:
        certificate_data (str | bytes): The certificate to check.

    Returns:
        bool: True if the certificate is pem encoded, False otherwise.
    """
    try:
        if isinstance(certificate_data, str):
            # If there's any unicode here, an exception will be thrown and the function will return false
            sb_bytes = bytes(certificate_data, "ascii")
        elif isinstance(certificate_data, bytes):
            sb_bytes = certificate_data
        else:
            raise ValueError("Argument must be string or bytes")

        return base64.b64encode(base64.b64decode(sb_bytes)) == sb_bytes
    except Exception:
        return False


def _convert_pem_to_der(certificate_data: Union[str, bytes]) -> bytes:
    """This function is used to convert a pem encoded certificate to a der encoded certificate.

    Args:
        certificate_data: The certificate to convert.

    Returns:
        bytes: The der encoded certificate.
    """
    if isinstance(certificate_data, str):
        # If there's any unicode here, an exception will be thrown and the function will return false
        certificate_data = bytes(certificate_data, "ascii")

    return base64.b64decode(certificate_data)


def _invalid_file(file: str, **kwargs: any) -> None:
    """This function is used to handle invalid filetypes.

    Args:
        file: The path to the file

    Optional Args:
        **kwargs: Set tbs_hash to sha256, sha384, or sha512 to emit a
            TBSCertificate hash signature list instead of the full certificate.
            Set signature_list_version to 2 to omit SignatureOwner and
            TimeOfRevocation.

    Raises:
        ValueError: If the file is invalid, raise a ValueError.
    """
    raise ValueError(f"Invalid filetype for conversion: {file}")


def _convert_empty_to_signature_list(file: str, signature_owner: str, **kwargs: any) -> bytes:
    """This function is used to handle special cases where the DBX is empty.

    Args:
        file: The path to the file
        signature_owner: The signature owner. Defaults to DEFAULT_MS_SIGNATURE_GUID.

    Optional Args:
        **kwargs: Additional arguments to be passed to the function (These will be intentionally ignored)

    Raises:
        ValueError: If the file is invalid, raise a ValueError.
    """
    if signature_owner is not None and not isinstance(signature_owner, uuid.UUID):
        signature_owner = uuid.UUID(signature_owner)

    # Using EFI_CERT_X509_GUID as the typeguid for the signature list only because
    # and has limited uses today. This is a special case for the empty signature list
    siglist = EfiSignatureList(typeguid=EfiSignatureDataFactory.EFI_CERT_X509_GUID)

    # This is a special case. The file provided is not a valid certificate, but signals that
    # should create an empty signature list.
    siglist.AddSignatureHeader(None, SigSize=EfiSignatureDataEfiCertX509.STATIC_STRUCT_SIZE)
    return siglist.encode()


def _convert_crt_to_signature_list(file: str, signature_owner: str, **kwargs: any) -> bytes:
    """This function converts a single crt file to a signature list.

    Args:
        file: The path to the crt file
        signature_owner: The signature owner. Defaults to DEFAULT_MS_SIGNATURE_GUID.

    Optional Args:
        **kwargs: Additional arguments to be passed to the function (These will be intentionally ignored)

    Returns:
        bytes: The signature list
    """
    tbs_hash = kwargs.get("tbs_hash")
    signature_list_version = kwargs.get("signature_list_version", 1)
    if tbs_hash is not None:
        with open(file, "rb") as crt_file:
            return create_x509_tbs_hash_signature_list(
                crt_file.read(),
                signature_owner,
                tbs_hash,
                signature_list_version,
            )

    if signature_list_version == 2:
        with open(file, "rb") as crt_file:
            certificate = _load_x509_certificate(crt_file.read())
        certificate_der = certificate.public_bytes(Encoding.DER)
        return _encode_signature_list(X509_V2_GUID, [certificate_der])
    if signature_list_version != 1:
        raise ValueError(f"Unsupported EFI signature list version: {signature_list_version}")

    if signature_owner is not None and not isinstance(signature_owner, uuid.UUID):
        signature_owner = uuid.UUID(signature_owner)

    siglist = EfiSignatureList(typeguid=EfiSignatureDataFactory.EFI_CERT_X509_GUID)

    with open(file, "rb") as crt_file, TemporaryFile() as temp_file:
        certificate = crt_file.read()
        if _is_pem_encoded(certificate):
            certificate = _convert_pem_to_der(certificate)

        temp_file.write(certificate)
        temp_file.seek(0)

        sigdata = EfiSignatureDataFactory.create(EfiSignatureDataFactory.EFI_CERT_X509_GUID, temp_file, signature_owner)

        # X.509 certificates are variable size, so they must be contained in their own signature list
        siglist.AddSignatureHeader(None, SigSize=sigdata.get_total_size())
        siglist.AddSignatureData(sigdata)

    return siglist.encode()


def _load_x509_certificate(certificate_data: bytes) -> x509.Certificate:
    """Load a DER, PEM, or base64-encoded DER X.509 certificate."""
    if certificate_data.startswith(b"-----BEGIN CERTIFICATE-----"):
        return x509.load_pem_x509_certificate(certificate_data)
    if _is_pem_encoded(certificate_data):
        certificate_data = _convert_pem_to_der(certificate_data)
    return x509.load_der_x509_certificate(certificate_data)


def _encode_signature_list(
    signature_type: uuid.UUID,
    signature_data: list[bytes],
    signature_size: Optional[int] = None,
) -> bytes:
    """Encode entries of one size into an EFI_SIGNATURE_LIST."""
    if signature_size is None:
        if not signature_data:
            raise ValueError("Signature data must not be empty when SignatureSize is not provided")
        signature_size = len(signature_data[0])
    if any(len(entry) != signature_size for entry in signature_data):
        raise ValueError("All EFI signature list entries must have the same size")

    signature_list_size = EfiSignatureList.STATIC_STRUCT_SIZE + (signature_size * len(signature_data))
    return (
        signature_type.bytes_le + struct.pack("<III", signature_list_size, 0, signature_size) + b"".join(signature_data)
    )


def create_hash_signature_list(
    signature_hashes: list[bytes],
    signature_owner: Optional[Union[str, uuid.UUID]],
    hash_algorithm: str,
    signature_list_version: int = 1,
) -> bytes:
    """Create a raw hash EFI signature list."""
    normalized_hash = hash_algorithm.lower().replace("-", "")
    try:
        digest_size = hashlib.new(normalized_hash).digest_size
    except ValueError as exception:
        raise ValueError(f"Unsupported hash algorithm: {hash_algorithm}") from exception

    if signature_list_version == 1:
        signature_type = HASH_GUIDS.get(normalized_hash)
        if signature_owner is None:
            raise ValueError("V1 hash entries require a SignatureOwner")
        if not isinstance(signature_owner, uuid.UUID):
            signature_owner = uuid.UUID(signature_owner)
        entries = [signature_owner.bytes_le + signature_hash for signature_hash in signature_hashes]
        signature_size = 16 + digest_size
    elif signature_list_version == 2:
        signature_type = HASH_V2_GUIDS.get(normalized_hash)
        entries = signature_hashes
        signature_size = digest_size
    else:
        raise ValueError(f"Unsupported EFI signature list version: {signature_list_version}")

    if signature_type is None:
        raise ValueError(f"Unsupported hash algorithm: {hash_algorithm}")
    if any(len(signature_hash) != digest_size for signature_hash in signature_hashes):
        raise ValueError(f"Invalid {hash_algorithm} hash size")

    return _encode_signature_list(signature_type, entries, signature_size)


def create_x509_tbs_hash_signature_list(
    certificate_data: bytes,
    signature_owner: Optional[Union[str, uuid.UUID]],
    hash_algorithm: str,
    signature_list_version: int = 1,
) -> bytes:
    """Create an X.509 TBSCertificate hash EFI signature list.

    Args:
        certificate_data: DER, PEM, or base64-encoded DER X.509 certificate.
        signature_owner: SignatureOwner GUID for a V1 EFI_SIGNATURE_DATA.
            Ignored for V2.
        hash_algorithm: SHA-256, SHA-384, SHA-512, or SM3.
        signature_list_version: 1 for EFI_SIGNATURE_DATA or 2 for
            EFI_SIGNATURE_V2_DATA.

    V1 TimeOfRevocation is zero: unused in db, or revocation at all times in dbx.
    V2 entries omit this field.

    Returns:
        The encoded EFI_SIGNATURE_LIST.

    Raises:
        ValueError: The hash algorithm or certificate encoding is unsupported.
    """
    normalized_hash = hash_algorithm.lower().replace("-", "")
    if signature_list_version == 1:
        signature_type = X509_TBS_HASH_GUIDS.get(normalized_hash)
    elif signature_list_version == 2:
        signature_type = X509_TBS_HASH_V2_GUIDS.get(normalized_hash)
    else:
        raise ValueError(f"Unsupported EFI signature list version: {signature_list_version}")

    if signature_type is None:
        raise ValueError(f"Unsupported X.509 TBS hash algorithm: {hash_algorithm}")

    certificate = _load_x509_certificate(certificate_data)

    digest = hashlib.new(normalized_hash, certificate.tbs_certificate_bytes).digest()
    if signature_list_version == 1:
        if signature_owner is None:
            raise ValueError("V1 X.509 TBS hash entries require a SignatureOwner")
        if not isinstance(signature_owner, uuid.UUID):
            signature_owner = uuid.UUID(signature_owner)
        signature_data = signature_owner.bytes_le + digest + bytes(16)
    else:
        signature_data = digest

    return _encode_signature_list(signature_type, [signature_data])


def _convert_csv_to_signature_list(file: str, signature_owner: str, target_arch: str = None, **kwargs: any) -> bytes:
    """This function is used to handle the csv files.

    This function expects to be given a csv file with the following format:
    SHA 256 FLAT, PE256 Authenticode, filename, Architecture, Partner, CVEs, Revocation List Date

    This file may be found on uefi.org/revocationlistfile

    Args:
        file: The path to the crt file
        signature_owner: The signature owner. Defaults to DEFAULT_MS_SIGNATURE_GUID.
        target_arch: the arch to filter on when parsing the csv

    Optional Args:
        **kwargs: Additional arguments to be passed to the function (These will be intentionally ignored)

    Returns:
        bytes: The signature list
    """
    signature_hashes = []
    with open(file, "r") as csv_file:
        csv_reader = csv.reader(csv_file, delimiter=",")
        for i, row in enumerate(csv_reader):
            if i == 0:
                continue

            authenticode_hash = row[1]
            architecture = ARCH_MAP.get(row[3], None)

            if architecture is None:
                raise ValueError(f"Invalid architecture: {architecture}")
            if target_arch is not None and architecture != target_arch:
                logging.debug(f"Skipping {architecture} because it is not in the target architectures.")
                continue

            signature_hashes.append(bytes.fromhex(authenticode_hash))

    return create_hash_signature_list(
        signature_hashes,
        signature_owner,
        "sha256",
        kwargs.get("signature_list_version", 1),
    )


def _convert_json_to_signature_list(file: str, signature_owner: str, target_arch: str = None, **kwargs: any) -> bytes:
    """Converts a JSON file containing image hashes to an EFI signature list.

    Args:
        file (str): The path to the JSON file containing the image hashes.
        signature_owner (str): The UUID of the signature owner. If not a UUID instance, it will be converted.
        target_arch (str, optional): The target architecture to filter the hashes. Defaults to None.
        **kwargs (any): Additional keyword arguments.

    Returns:
        bytes: The encoded EFI signature list.

    Raises:
        ValueError: If a hash type or hash size in the JSON file is unsupported.
    Example JSON format:
        {
            "images": {
                "x64": [
                    {
                        "authenticodeHash": "80B4D96931BF0D02FD91A61E19D14F1DA452E66DB2408CA8604D411F92659F0A",
                        "hashType": "SHA256",
                        "flatHash": "",
                        "filename": "shim.efi",
                        "description": "",
                        "companyName": "Unknown",
                        "dateOfAddition": "2018-04-01",
                        "signingAuthority": "CN = Microsoft Corporation UEFI CA 2011"
                    }
                ]
            }
        }
    """
    signature_hashes = {}
    with open(file, "r") as json_file:
        data = json.load(json_file)
        hashes = data["images"]
        for arch in hashes:
            if target_arch is not None and arch != target_arch:
                logging.debug(f"Skipping {arch} because it is not in the target architectures.")
                continue

            for hash in hashes[arch]:
                authenticode_hash = hash["authenticodeHash"]
                hash_algorithm = hash["hashType"].lower().replace("-", "")
                signature_hashes.setdefault(hash_algorithm, []).append(bytes.fromhex(authenticode_hash))

    signature_list_version = kwargs.get("signature_list_version", 1)
    return b"".join(
        create_hash_signature_list(
            hashes,
            signature_owner,
            hash_algorithm,
            signature_list_version,
        )
        for hash_algorithm, hashes in signature_hashes.items()
    )


def _create_time_based_payload(esl_payload: bytes) -> bytes:
    """This function creates a authenticated variable with an empty signature for the provided payload.

    Args:
        esl_payload (bytes): The secure boot efi signature list

    Returns:
        (bytes): an authenticated variable with an empty signature
    """
    # See the following for code implementation:
    # https://github.com/microsoft/mu_tiano_plus/blob/5c96768c404d1e4e32b1fea6bfd83e588c0f5d67/SecurityPkg/Library/AuthVariableLib/AuthService.c#L656C13-L656C52
    #
    # This is the ASN.1 structure and it's encoding of the AUTHINFO2 signature currently needed to initialize
    # a secure boot variable without being signed:

    # ContentInfo SEQUENCE (4 elem)
    content_info_sequence = [0x30, 0x23]
    #   contentType ContentType [?] INTEGER 1
    content_type_integer = [0x02, 0x01, 0x01]
    #   content [0] [?] SET (1 elem)
    content_set = [0x31, 0x0F]
    #       ANY SEQUENCE (2 elem)
    any_sequence = [
        0x30,
        0x0D,
        # OBJECT IDENTIFIER 2.16.840.1.101.3.4.2.1 (sha-256, NIST Algorithm)
        0x06,
        0x09,
        0x60,
        0x86,
        0x48,
        0x01,
        0x65,
        0x03,
        0x04,
        0x02,
        0x01,
        # NULL
        0x05,
        0x00,
    ]
    #   SEQUENCE (1 elem)
    sequence = [
        0x30,
        0x0B,
        # OBJECT IDENTIFIER 1.2.840.113549.1.7.1 (data, PKCS #7)
        0x06,
        0x09,
        0x2A,
        0x86,
        0x48,
        0x86,
        0xF7,
        0x0D,
        0x01,
        0x07,
        0x01,
    ]
    # SET (0 elements)
    set_empty = [0x31, 0x00]

    # Combine all sections
    empty_pkcs7_signature = bytearray(
        content_info_sequence + content_type_integer + content_set + any_sequence + sequence + set_empty
    )

    buffer = io.BytesIO()
    buffer.write(empty_pkcs7_signature)
    buffer.seek(0)

    # Microsoft uses "2010-03-06T19:17:21Z" for all secure boot UEFI authenticated variables
    efi_time = EfiTime(time=datetime.datetime(2010, 3, 6, 19, 17, 21))
    auth_info2 = WinCertUefiGuid()

    # Add the empty PKCS7 signature to the AUTHINFO2 structure
    auth_info2.add_cert_data(buffer)

    # Create the header for the authenticated variable
    header = efi_time.encode() + auth_info2.encode()

    # Return the header + the original secure boot efi signature list
    return header + esl_payload


def build_default_keys(keystore: dict) -> dict:
    """This function is used to build the default keys for secure boot.

    Args:
        keystore: A [variable, arch] keyed dictionary containing the matching file in hex format

    Returns:
        a dictionary containing the hex representation of the file

    """
    logging.info("Building default keys for secure boot.")

    default_keys = {}

    # Add handlers here for different file types.
    file_handler = {
        ".crt": _convert_crt_to_signature_list,
        ".der": _convert_crt_to_signature_list,  # DER is just a more specific certificate format than CRT
        ".csv": _convert_csv_to_signature_list,
        ".empty": _convert_empty_to_signature_list,
        ".json": _convert_json_to_signature_list,
    }

    # The json file should be a list of signatures including the owner of the signature.
    for variable in keystore:
        for arch in set(ARCH_MAP.values()):
            # Skip generating this blob if arch is specified and it does not match
            if keystore[variable].get("arch", arch) != arch:
                logging.debug(f"Skipping {variable} for {arch} due to config file settings.")
                continue

            # The signature database is a byte array that will be added to the default keys.
            signature_database = bytes()

            files = keystore[variable]["files"]
            # The files should be handled differently depending on the file extension.
            for file_dict in files:
                # Get the file extension.
                file_path = Path(file_dict["path"])
                file_ext = file_path.suffix.lower()

                signature_owner = file_dict.get("signature_owner", None)
                tbs_hash = file_dict.get("tbs_hash")
                signature_list_version = file_dict.get("signature_list_version", 1)
                certificate_format = file_dict.get("certificate_format")
                if certificate_format is not None:
                    if file_ext not in (".crt", ".der"):
                        raise ValueError(f"certificate_format requires a certificate file: {file_path}")
                    if certificate_format == "x509":
                        if tbs_hash is not None:
                            raise ValueError("certificate_format = x509 cannot be combined with tbs_hash")
                    elif certificate_format in ("tbs-v1", "tbs-v2"):
                        version = 1 if certificate_format == "tbs-v1" else 2
                        if "signature_list_version" in file_dict and signature_list_version != version:
                            raise ValueError(
                                f"certificate_format = {certificate_format} conflicts with signature_list_version"
                            )
                        signature_list_version = version
                        tbs_hash = file_dict.get("tbs_hash", "sha256")
                    else:
                        raise ValueError(f"Unsupported certificate_format: {certificate_format}")

                if signature_owner is None and signature_list_version != 2:
                    signature_owner = INSTANCE_SIGNATURE_OWNER
                    logging.warning(
                        "No signature owner provided for %s. Using random signature owner %s.",
                        file_path,
                        signature_owner,
                    )

                # skip files that do not have an extension
                if file_ext is None or file_ext == "":
                    continue

                convert_handler = file_handler.get(file_ext, _invalid_file)

                logging.info("Converting %s to signature list.", file_path)

                signature_database += convert_handler(
                    file=file_path,
                    signature_owner=signature_owner,
                    target_arch=arch,
                    tbs_hash=tbs_hash,
                    signature_list_version=signature_list_version,
                )

                logging.info("Appended %s to signature database for variable %s.", file_path, variable)

            default_keys[arch, variable] = signature_database

            logging.debug("Signature Database for %s:", variable)

    return default_keys


def create_readme(keystore: dict, arch: str) -> str:
    """Generates a README.md file for a given architecture.

    Args:
        keystore: A dictionary containing the keys mapped to certificates and hashes.
        arch: The architecture to filter on when creating the readme

    Returns:
        a string representing the readme.
    """
    readme = f"# {arch.capitalize()} Secure Boot Defaults\n"

    # rewrite the first line of the information file to include the architecture
    readme += FIRMWARE_INFORMATION[1:]

    for key, value in keystore.items():
        # Filter out Tables not used for the specific architecture
        if keystore[key].get("arch", arch) != arch:
            logging.debug(f"Skipping {key} for {arch} due to config file settings.")
            continue
        readme += f"\n## {key}\n\n"

        if value.get("help", ""):
            readme += f"{_split_text_by_length(value.get('help', ''))}\n\n"
        readme += "Files Included:\n\n"

        for file_dict in value["files"]:
            # Filter out Files not used for the specific architecture
            if "arch" in file_dict:
                if file_dict.get("arch", arch) != arch:
                    continue
            else:
                # If the file does not have an architecture specified, it is assumed to be for all architectures
                pass

            if file_dict.get("url", None) is not None:
                readme += f"* {file_dict['path']}\n  * <{file_dict['url']}>\n"
            else:
                readme += f"* {file_dict['path']}\n"

    readme += "\n---\n\n"

    readme += LICENSE

    return bytes(readme, "utf-8")


def create_folder(directory: Path) -> None:
    """Creates a folder if it does not exist.

    Args:
        directory (Path): The path to the folder to create.
    """
    directory.mkdir(exist_ok=True, parents=True)
    directory.touch()


def create_binary(file: str, data: bytes) -> None:
    """Creates a binary file.

    Args:
        file (str): The path to the file to create.
        data (bytes): The data to write to the file.
    """
    file_path = Path(file)
    if file_path.exists():
        file_path.unlink()

    with open(file, "wb") as f:
        f.write(data)


def main() -> int:
    """Main entry point into the tool."""
    import argparse
    import pathlib

    try:
        import tomli as tomllib
    except Exception:
        import tomllib

    parser = argparse.ArgumentParser(description="Build the default keys for secure boot.")
    parser.add_argument(
        "--keystore",
        help="A json file containing the keys mapped to certificates and hashes.",
        default="keystore.toml",
        required=True,
    )
    parser.add_argument(
        "-o",
        "--output",
        type=pathlib.Path,
        default=pathlib.Path.cwd() / "Artifacts",
        help="The output directory for the default keys.",
    )
    args = parser.parse_args()

    with open(args.keystore, "rb") as f:
        keystore = tomllib.load(f)

        # First create the output folder if it does not exist
        output_folder = Path(args.output)
        create_folder(output_folder)

        template_name = os.path.basename(args.keystore).split(".")[0]

        # Build the default key binaries; filters on requested architectures in the configuration file.
        default_keys = build_default_keys(keystore)

        # Write the keys to the output directory and create a README.md file for each architecture.
        for key, value in default_keys.items():
            arch, variable = key

            arch_folder = output_folder / arch.capitalize()
            create_folder(arch_folder)

            template_folder = arch_folder / template_name
            create_folder(template_folder)

            # Create the firmware binaries for the default keys
            firmware_folder = template_folder / "Firmware"
            create_folder(firmware_folder)

            out_file = firmware_folder / f"{variable}.bin"
            create_binary(out_file, value)

            # Intentionally recreate the README.md file
            readme_path = firmware_folder / "README.md"
            create_binary(readme_path, create_readme(keystore, arch))

            # Create the imaging binaries for the default keys
            # These are special binaries that are used by Project Mu based firmware
            # to enable secure boot in the imaging process.
            imaging_folder = template_folder / "Imaging"
            create_folder(imaging_folder)

            out_file = imaging_folder / f"{variable}.bin"
            create_binary(out_file, _create_time_based_payload(value))

            # Intentionally recreate the README.md file
            imaging_readme_path = imaging_folder / "README.md"
            imaging_info = IMAGING_INFORMATION.encode()
            imaging_info += b"\n\n" + b"-" * 80 + b"\n\n"
            imaging_info += LICENSE.encode()
            create_binary(imaging_readme_path, imaging_info)

    logging.info("Default keys created successfully. See %s for details.", args.output)

    return 0


def _split_text_by_length(text: str, max_length: int = 120) -> str:
    """Inserts newline characters into text to ensure that no line is longer than max_length.

    Args:
        text: The text to split.
        max_length: The maximum length of each line.

    Returns:
        str: The text with newline characters inserted.
    """
    lines = []
    current_line = ""

    words = text.split()
    for word in words:
        if len(current_line) + len(word) + 1 <= max_length:
            if current_line:
                current_line += " "
            current_line += word
        else:
            lines.append(current_line)
            current_line = word
    if current_line:
        lines.append(current_line)

    return "\n".join(lines)


if __name__ == "__main__":
    import sys

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    sys.exit(main())
