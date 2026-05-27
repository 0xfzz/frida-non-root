# frida-non-root

Automation script to inject Frida Gadget into Android APKs for non-rooted testing.

## Features
- **Automatic Dependency Management:** Downloads `apktool.jar` and `uber-apk-signer.jar` automatically.
- **Modern Injection Methods:**
    - **Native Patching:** (Default if `patchelf` is present) Patches an existing native library to load Frida. More robust against obfuscation.
    - **Smali Injection:** (Fallback) Injects load logic into the Main Activity's `<clinit>`.
- **Automatic Signing:** Uses `uber-apk-signer` for alignment and signing in one step.
- **Architecture Support:** Automatically detects and patches all available architectures.

## Quick Start

```bash
./run.sh path/to/app.apk -o patched_app.apk
```

This will set up a Python virtual environment, install dependencies, and run the patcher.

## Manual Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 patch-apk.py path/to/app.apk -o patched_app.apk
```

## Usage

```
python3 patch-apk.py path/to/app.apk -o patched_app.apk
```

### Options

| Option | Description | Default |
|--------|-------------|---------|
| `-o, --output` | Output APK filename | `patched.apk` |
| `-a, --arch` | Target architecture (arm64-v8a, armeabi-v7a, x86, x86_64) | `auto` (detect all) |
| `-v, --frida-version` | Frida version to use | `latest` |
| `--method` | Injection method: `native`, `smali`, or `auto` | `auto` |

## Requirements
- **Java (JRE):** For running Apktool and UberSigner.
- **patchelf:** (Optional, recommended) For native library patching. Install via `sudo apt install patchelf`.
- **Python 3:** With `requests` library.

## References

- [Original Guide (Koz.io)](https://koz.io/using-frida-on-android-without-root/)
- [Frida Non-Root Repository (kiks7)](https://github.com/kiks7/frida-non-root)
- [Uber APK Signer (patrickfav)](https://github.com/patrickfav/uber-apk-signer)
- [Frida Gadget Documentation](https://frida.re/docs/gadget/)
