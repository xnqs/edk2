#!/usr/bin/env python3
"""
Offline Secure Boot NVRAM enrollment tool for OVMF_VARS.fd.

Enrolls:
  - PK:  ASUS-styled OEM Platform Key (generated via openssl or supplied via --pk-der)
  - KEK: Microsoft Corporation KEK CA 2011 + Microsoft Corporation KEK 2K CA 2023
  - db:  Microsoft Windows Production PCA 2011, Microsoft Corporation UEFI CA 2011,
         Microsoft UEFI CA 2023, Microsoft Option ROM UEFI CA 2023, Windows UEFI CA 2023
  - dbx: Official Microsoft/UEFI amd64 DBXUpdate.bin (or empty SHA-256 baseline if omitted)
  - SecureBootEnable = 1, CustomMode = 0 (User Mode, Secure Boot active on first boot)

All Microsoft certificates are extracted directly from OvmfPkg/EnrollDefaultKeys/AuthData.c.
"""

import argparse
import os
import re
import struct
import subprocess
import tempfile
import uuid

# Standard UEFI GUIDs
EFI_AUTHENTICATED_VARIABLE_GUID = uuid.UUID("aaf32c78-947b-439a-a180-2e144ec37792")
EFI_GLOBAL_VARIABLE_GUID        = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")
EFI_IMAGE_SECURITY_DB_GUID      = uuid.UUID("d719b2cb-3d3a-4596-a3bc-dad00e67656f")
EFI_SECURE_BOOT_ENABLE_GUID     = uuid.UUID("f0a30bc7-af08-4556-99c4-001009c93a44")
EFI_CUSTOM_MODE_ENABLE_GUID     = uuid.UUID("c076ec0c-7028-4399-a072-71ee5c448b9f")
EFI_CERT_X509_GUID              = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072")
EFI_CERT_SHA256_GUID            = uuid.UUID("c1c41626-504c-4092-aca9-41f936934328")
MICROSOFT_VENDOR_GUID           = uuid.UUID("77fa9abd-0359-4d32-bd60-28f4e78f784b")
ASUS_OEM_OWNER_GUID             = uuid.UUID("6f8d3b50-8c3e-4b2a-9a14-104386940001")

# UEFI Variable Attributes
EFI_VARIABLE_NON_VOLATILE                          = 0x00000001
EFI_VARIABLE_BOOTSERVICE_ACCESS                    = 0x00000002
EFI_VARIABLE_RUNTIME_ACCESS                        = 0x00000004
EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS = 0x00000020

ATTR_NV_BS       = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS
ATTR_NV_BS_RT_AT = (
    EFI_VARIABLE_NON_VOLATILE
    | EFI_VARIABLE_BOOTSERVICE_ACCESS
    | EFI_VARIABLE_RUNTIME_ACCESS
    | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS
)

VARIABLE_DATA = 0x55AA
VAR_ADDED     = 0x3F


def extract_c_byte_array(auth_data_c_path: str, symbol: str) -> bytes:
    text = open(auth_data_c_path, "r", encoding="utf-8").read()
    m = re.search(rf"{re.escape(symbol)}\s*\[\s*\]\s*=\s*\{{(.*?)\}};", text, re.S)
    if not m:
        raise ValueError(f"Symbol {symbol} not found in {auth_data_c_path}")
    hex_bytes = re.findall(r"0x([0-9a-fA-F]{2})", m.group(1))
    return bytes(int(b, 16) for b in hex_bytes)


def make_esl_x509(cert_der: bytes, owner: uuid.UUID) -> bytes:
    sig_size = 16 + len(cert_der)
    list_size = 28 + sig_size
    return (
        EFI_CERT_X509_GUID.bytes_le
        + struct.pack("<III", list_size, 0, sig_size)
        + owner.bytes_le
        + cert_der
    )


def parse_dbx_auth2(dbx_path: str):
    """Extract (EFI_TIME_16B, ESL_bytes) from an EFI_VARIABLE_AUTHENTICATION_2 DBXUpdate.bin."""
    blob = open(dbx_path, "rb").read()
    if len(blob) < 40:
        raise ValueError("DBX file too short")
    efi_time = blob[:16]
    # WIN_CERTIFICATE_UEFI_GUID starts at offset 16: dwLength is UINT32 at offset 16
    dw_length = struct.unpack_from("<I", blob, 16)[0]
    esl_offset = 16 + dw_length
    if esl_offset >= len(blob):
        raise ValueError(f"Invalid WIN_CERTIFICATE dwLength={dw_length} in {dbx_path}")
    esl_data = blob[esl_offset:]

    # Validate EFI_SIGNATURE_LIST chain
    pos = 0
    list_count = 0
    while pos < len(esl_data):
        if pos + 28 > len(esl_data):
            raise ValueError("Truncated EFI_SIGNATURE_LIST in DBX")
        list_size, hdr_size, sig_size = struct.unpack_from("<III", esl_data, pos + 16)
        if list_size < 28 or pos + list_size > len(esl_data):
            raise ValueError(f"Invalid SignatureListSize={list_size} at offset {pos}")
        pos += list_size
        list_count += 1
    return efi_time, esl_data, list_count


def generate_asus_pk_der(out_pem: str | None = None) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        key_path = os.path.join(tmp, "pk.key")
        crt_path = os.path.join(tmp, "pk.der")
        pem_path = out_pem or os.path.join(tmp, "pk.pem")
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-sha256", "-days", "7300",
                "-subj", "/C=TW/O=ASUSTeK COMPUTER INC./CN=ASUSTeK MotherBoard SW Key Certificate",
                "-keyout", key_path,
                "-out", pem_path,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "x509", "-in", pem_path, "-outform", "DER", "-out", crt_path],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return open(crt_path, "rb").read()


def pack_efi_time(year=2024, month=7, day=17, hour=0, minute=0, second=0) -> bytes:
    return struct.pack(
        "<HBBBBBBIhBB",
        year, month, day, hour, minute, second, 0,
        0,     # Nanosecond
        0,     # TimeZone
        0,     # Daylight
        0,     # Pad2
    )


def pack_auth_variable(
    name: str,
    vendor_guid: uuid.UUID,
    attributes: int,
    data: bytes,
    timestamp: bytes | None = None,
) -> bytes:
    name_bytes = (name + "\x00").encode("utf-16le")
    ts = timestamp if timestamp is not None else (b"\x00" * 16)
    assert len(ts) == 16
    hdr = (
        struct.pack("<HBBIQ", VARIABLE_DATA, VAR_ADDED, 0, attributes, 0)
        + ts
        + struct.pack("<III", 0, len(name_bytes), len(data))
        + vendor_guid.bytes_le
    )
    assert len(hdr) == 60
    rec = hdr + name_bytes + data
    # Pad to HEADER_ALIGNMENT = 4 with 0xFF
    rem = len(rec) % 4
    if rem:
        rec += b"\xff" * (4 - rem)
    return rec


def enroll_vars(
    vars_in: str,
    vars_out: str,
    auth_data_c: str,
    dbx_path: str | None = None,
    pk_der_path: str | None = None,
) -> None:
    raw = bytearray(open(vars_in, "rb").read())

    # Validate FV header & Authenticated Variable Store header
    if raw[0x28:0x2C] != b"_FVH":
        raise ValueError("Input file is not a valid UEFI Firmware Volume (_FVH missing)")
    fv_hdr_len = struct.unpack_from("<H", raw, 0x30)[0]
    vs_sig = uuid.UUID(bytes_le=bytes(raw[fv_hdr_len : fv_hdr_len + 16]))
    if vs_sig != EFI_AUTHENTICATED_VARIABLE_GUID:
        raise ValueError(f"Expected EFI_AUTHENTICATED_VARIABLE_GUID, found {vs_sig}")
    vs_size = struct.unpack_from("<I", raw, fv_hdr_len + 16)[0]
    vs_format, vs_state = raw[fv_hdr_len + 20], raw[fv_hdr_len + 21]
    if vs_format != 0x5A or vs_state != 0xFE:
        raise ValueError(f"Unexpected VariableStore Format/State: 0x{vs_format:02x}/0x{vs_state:02x}")

    data_start = fv_hdr_len + 28
    data_end = fv_hdr_len + vs_size

    # Verify target store is currently empty (or find end of existing entries)
    cursor = data_start
    while cursor + 2 <= data_end:
        start_id = struct.unpack_from("<H", raw, cursor)[0]
        if start_id == 0xFFFF:
            break
        if start_id != VARIABLE_DATA:
            raise ValueError(f"Unexpected StartId 0x{start_id:04x} at offset 0x{cursor:x}")
        name_size, data_size = struct.unpack_from("<II", raw, cursor + 36)
        cursor += 60 + name_size + data_size
        if cursor % 4:
            cursor += 4 - (cursor % 4)

    # 1. PK
    if pk_der_path:
        pk_der = open(pk_der_path, "rb").read()
    else:
        pk_der = generate_asus_pk_der()
    pk_esl = make_esl_x509(pk_der, ASUS_OEM_OWNER_GUID)

    # 2. KEK (Microsoft 2011 + 2023)
    kek_2011 = extract_c_byte_array(auth_data_c, "mMicrosoftKek")
    kek_2023 = extract_c_byte_array(auth_data_c, "mMicrosoftKek2023")
    kek_esl = (
        make_esl_x509(kek_2011, MICROSOFT_VENDOR_GUID)
        + make_esl_x509(kek_2023, MICROSOFT_VENDOR_GUID)
    )

    # 3. db (Microsoft Windows Production PCA 2011 + UEFI CA 2011 + 2023 CAs)
    db_symbols = [
        "mMicrosoftPca",
        "mMicrosoftUefiCa",
        "mMicrosoftUefiCa2023",
        "mMicrosoftUefiOpRom2023",
        "mWindowsUefi2023",
    ]
    db_esl = b"".join(
        make_esl_x509(extract_c_byte_array(auth_data_c, sym), MICROSOFT_VENDOR_GUID)
        for sym in db_symbols
    )

    # 4. dbx
    default_ts = pack_efi_time(2024, 7, 17)
    if dbx_path:
        dbx_ts, dbx_esl, dbx_lists = parse_dbx_auth2(dbx_path)
        print(f"Loaded DBX ({len(dbx_esl)} bytes, {dbx_lists} signature list(s)) from {dbx_path}")
    else:
        sha_null = extract_c_byte_array(auth_data_c, "mSha256OfDevNull")
        sig_size = 16 + len(sha_null)
        dbx_esl = (
            EFI_CERT_SHA256_GUID.bytes_le
            + struct.pack("<III", 28 + sig_size, 0, sig_size)
            + MICROSOFT_VENDOR_GUID.bytes_le
            + sha_null
        )
        dbx_ts = default_ts
        print("Loaded minimal SHA-256 placeholder DBX")

    entries = [
        ("dbx", EFI_IMAGE_SECURITY_DB_GUID, ATTR_NV_BS_RT_AT, dbx_esl, dbx_ts),
        ("db", EFI_IMAGE_SECURITY_DB_GUID, ATTR_NV_BS_RT_AT, db_esl, default_ts),
        ("KEK", EFI_GLOBAL_VARIABLE_GUID, ATTR_NV_BS_RT_AT, kek_esl, default_ts),
        ("PK", EFI_GLOBAL_VARIABLE_GUID, ATTR_NV_BS_RT_AT, pk_esl, default_ts),
        ("SecureBootEnable", EFI_SECURE_BOOT_ENABLE_GUID, ATTR_NV_BS, b"\x01", None),
        ("CustomMode", EFI_CUSTOM_MODE_ENABLE_GUID, ATTR_NV_BS, b"\x00", None),
    ]

    for name, guid, attrs, payload, ts in entries:
        rec = pack_auth_variable(name, guid, attrs, payload, ts)
        if cursor + len(rec) > data_end:
            raise RuntimeError(f"Variable store overflow writing {name} ({cursor + len(rec)} > {data_end})")
        raw[cursor : cursor + len(rec)] = rec
        cursor += len(rec)
        print(f"  Enrolled {name:16s} ({len(payload):5d} bytes, attrs=0x{attrs:02x})")

    with open(vars_out, "wb") as f:
        f.write(raw)
    print(f"Wrote enrolled NVRAM image: {vars_out} (used {cursor - data_start} / {data_end - data_start} bytes)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Enroll Secure Boot keys offline into OVMF_VARS.fd")
    parser.add_argument("--input", required=True, help="Empty template OVMF_VARS.fd")
    parser.add_argument("--output", required=True, help="Output enrolled OVMF_VARS_SECBOOT.fd")
    parser.add_argument(
        "--auth-data-c",
        default=os.path.join(os.path.dirname(__file__), "AuthData.c"),
        help="Path to OvmfPkg/EnrollDefaultKeys/AuthData.c",
    )
    parser.add_argument("--dbx", default=None, help="Optional Microsoft DBXUpdate.bin (EFI_VARIABLE_AUTHENTICATION_2)")
    parser.add_argument("--pk-der", default=None, help="Optional DER-encoded OEM Platform Key certificate")
    args = parser.parse_args()
    enroll_vars(args.input, args.output, args.auth_data_c, args.dbx, args.pk_der)


if __name__ == "__main__":
    main()
