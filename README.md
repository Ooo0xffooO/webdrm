# WebDRM Init Segment Encryption

## Overview

This tool is used to process MP4 initialization segments that are wrapped by WebDRM encryption.

The project does not include or provide an `init.mp4` sample file. Users must provide the encrypted init segment obtained from their own playback flow and pass it to the tool through command-line arguments.

After successful decryption, the output file is a standard MP4 init segment. It should be parseable as a normal MP4 structure, usually containing boxes such as `ftyp`, `moov`, `pssh`, and `tenc`.

## Required Inputs

The tool requires three arguments:

- `--wds-key`: The WDS key obtained from the playback flow.
- `--input`: Path to the encrypted init segment.
- `--output`: Path for the decrypted init segment.

Example:

```powershell
python .\webdrm_pycryptodomex.py -k "WDS_KEY" -i encrypted_init.mp4 -o init_dec.mp4
```

To verify the time validity of the WDS key, add:

```powershell
--verify-wds
```

Full example:

```powershell
python .\webdrm_pycryptodomex.py -k "WDS_KEY" -i encrypted_init.mp4 -o init_dec.mp4 --verify-wds
```

By default, WDS key time verification is disabled. This is useful for offline analysis of previously captured data, where the original WDS key may already be expired.

## Data Layout

An encrypted init segment contains a WebDRM header followed by an encrypted payload:

```text
encrypted init segment
  |-- WebDRM header: 48 bytes
  `-- encrypted payload: AES-128-CBC ciphertext
```

The first 48 bytes are the WebDRM header and are not part of the final MP4 init segment.

The tool recovers the AES key and IV from the WebDRM header, then decrypts the remaining payload with AES-128-CBC.

## Decryption Flow

The processing flow is:

```text
encrypted init segment
  -> parse WebDRM header
  -> recover AES key / IV
  -> skip the first 48 bytes
  -> decrypt payload with AES-128-CBC
  -> remove PKCS#7 padding
  -> output standard MP4 init segment
```

## Acknowledgements

Based on the original script by [zackmark29](https://github.com/zackmark29). This version reimplements the original WASM-based WebDRM decryption logic in pure Python.
