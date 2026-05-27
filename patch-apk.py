#!/usr/bin/env python3
import os
import sys
import argparse
import subprocess
import shutil
import re
import requests
import json
import lzma
import platform

# Configuration
TOOLS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin")
APKTOOL_JAR = os.path.join(TOOLS_DIR, "apktool.jar")
UBER_SIGNER_JAR = os.path.join(TOOLS_DIR, "uber-apk-signer.jar")

# Can be overridden by environment variables
FRIDA_VERSION = os.getenv("FRIDA_VERSION", "latest")
APKTOOL_URL = os.getenv("APKTOOL_URL", "https://github.com/iBotPeaches/Apktool/releases/download/v2.11.0/apktool_2.11.0.jar")
UBER_SIGNER_URL = os.getenv("UBER_SIGNER_URL", "https://github.com/patrickfav/uber-apk-signer/releases/download/v1.3.0/uber-apk-signer-1.3.0.jar")

class Logger:
    @staticmethod
    def info(msg): print(f"[*] {msg}")
    @staticmethod
    def success(msg): print(f"[+] {msg}")
    @staticmethod
    def error(msg): print(f"[-] {msg}")
    @staticmethod
    def warning(msg): print(f"[!] {msg}")

def run_cmd(cmd, check=True):
    try:
        return subprocess.run(cmd, check=check, capture_output=True, text=True)
    except subprocess.CalledProcessError as e:
        Logger.error(f"Command failed: {' '.join(cmd)}")
        Logger.error(e.stderr)
        if check: sys.exit(1)
        return e

def download_file(url, target):
    if os.path.exists(target):
        return
    Logger.info(f"Downloading {os.path.basename(target)}...")
    r = requests.get(url, stream=True)
    with open(target, 'wb') as f:
        shutil.copyfileobj(r.raw, f)

def get_latest_frida_version():
    r = requests.get("https://api.github.com/repos/frida/frida/releases/latest")
    return r.json()["tag_name"]

def download_frida_gadget(arch, version, target_dir):
    # Mapping for Frida arch
    arch_map = {
        "arm64-v8a": "android-arm64",
        "armeabi-v7a": "android-arm",
        "x86": "android-x86",
        "x86_64": "android-x86_64"
    }
    frida_arch = arch_map.get(arch)
    if not frida_arch:
        Logger.error(f"Unsupported architecture: {arch}")
        return None

    filename = f"frida-gadget-{version}-{frida_arch}.so.xz"
    url = f"https://github.com/frida/frida/releases/download/{version}/{filename}"
    target_xz = os.path.join(target_dir, filename)
    target_so = os.path.join(target_dir, "libfrida-gadget.so")

    if os.path.exists(target_so):
        return target_so

    Logger.info(f"Downloading Frida Gadget for {arch} ({version})...")
    download_file(url, target_xz)
    
    with lzma.open(target_xz) as f_in:
        with open(target_so, 'wb') as f_out:
            shutil.copyfileobj(f_in, f_out)
    
    os.remove(target_xz)
    return target_so

def find_main_activity(unpacked_dir):
    manifest_path = os.path.join(unpacked_dir, "AndroidManifest.xml")
    if not os.path.exists(manifest_path):
        return None
    
    with open(manifest_path, 'r') as f:
        content = f.read()
    
    # Look for activity with MAIN action and LAUNCHER category
    # This is a simplified regex, but usually works for AndroidManifest
    activities = re.findall(r'<activity[^>]+android:name="([^"]+)"', content)
    for activity in activities:
        # Check if this activity has the launcher intent filter
        # We search for the block containing this activity name
        pattern = rf'<activity[^>]+android:name="{activity}"(.*?)<\/activity>'
        match = re.search(pattern, content, re.DOTALL)
        if match:
            block = match.group(1)
            if "android.intent.action.MAIN" in block and "android.intent.category.LAUNCHER" in block:
                return activity
    
    # Fallback to the first activity if launcher not found
    if activities:
        return activities[0]
    return None

def inject_smali(unpacked_dir, activity_name):
    activity_path = activity_name.replace(".", "/") + ".smali"
    smali_dirs = [d for d in os.listdir(unpacked_dir) if d.startswith("smali")]
    
    target_file = None
    for s_dir in smali_dirs:
        full_path = os.path.join(unpacked_dir, s_dir, activity_path)
        if os.path.exists(full_path):
            target_file = full_path
            break
    
    if not target_file:
        Logger.error(f"Could not find smali file for {activity_name}")
        return False

    with open(target_file, 'r') as f:
        content = f.read()

    # Check if <clinit> already exists
    if ".method static constructor <clinit>()V" in content:
        Logger.info("Found existing static initializer, injecting into it...")
        lines = content.splitlines()
        new_lines = []
        in_clinit = False
        injected = False
        for line in lines:
            new_lines.append(line)
            if ".method static constructor <clinit>()V" in line:
                in_clinit = True
            if in_clinit and (".locals" in line or ".registers" in line) and not injected:
                # We need at least one register. If .locals 0, we'll have a problem, 
                # but most compilers use at least 1 or we can adjust.
                # For simplicity, we assume v0 is available or .locals is >= 1.
                new_lines.append("    const-string v0, \"frida-gadget\"")
                new_lines.append("    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V")
                injected = True
                in_clinit = False # Only inject once at the start
        
        if injected:
            with open(target_file, 'w') as f:
                f.write("\n".join(new_lines) + "\n")
            return True

    # If no <clinit>, inject a new one
    Logger.info("Static initializer not found, creating a new one...")
    clinit_code = [
        "",
        ".method static constructor <clinit>()V",
        "    .locals 1",
        "    const-string v0, \"frida-gadget\"",
        "    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V",
        "    return-void",
        ".end method",
        ""
    ]
    
    lines = content.splitlines()
    insert_idx = -1
    for i, line in enumerate(lines):
        if line.startswith(".method") or line.startswith("# direct methods"):
            insert_idx = i
            break
    
    if insert_idx != -1:
        for i, code_line in enumerate(clinit_code):
            lines.insert(insert_idx + i, code_line)
    else:
        lines.extend(clinit_code)

    with open(target_file, 'w') as f:
        f.write("\n".join(lines) + "\n")
    return True

def patch_native_lib(lib_path, gadget_name="libfrida-gadget.so"):
    # Check if patchelf is installed
    if not shutil.which("patchelf"):
        Logger.warning("patchelf not found. Skipping native library patching.")
        return False
    
    # We find the smallest library to patch to avoid overhead
    libs = [f for f in os.listdir(lib_path) if f.endswith(".so") and f != gadget_name]
    if not libs:
        return False
    
    target_lib = os.path.join(lib_path, sorted(libs, key=len)[0])
    Logger.info(f"Patching {os.path.basename(target_lib)} to load {gadget_name}...")
    run_cmd(["patchelf", "--add-needed", gadget_name, target_lib])
    return True

def main():
    parser = argparse.ArgumentParser(description="Modern Frida APK Patcher")
    parser.add_argument("apk", help="Input APK file")
    parser.add_argument("-o", "--output", help="Output APK filename", default="patched.apk")
    parser.add_argument("-a", "--arch", help="Target architecture (arm64-v8a, armeabi-v7a, etc.)", default="auto")
    parser.add_argument("-v", "--frida-version", help="Frida version to use", default=FRIDA_VERSION)
    parser.add_argument("--method", choices=["native", "smali", "auto"], default="auto", help="Injection method")
    
    args = parser.parse_args()

    # Ensure tools dir exists
    os.makedirs(TOOLS_DIR, exist_ok=True)
    download_file(APKTOOL_URL, APKTOOL_JAR)
    download_file(UBER_SIGNER_URL, UBER_SIGNER_JAR)

    # Get Frida version
    version = args.frida_version
    if version == "latest":
        version = get_latest_frida_version()

    # Unpack APK
    temp_dir = "temp_unpacked"
    if os.path.exists(temp_dir): shutil.rmtree(temp_dir)
    Logger.info("Unpacking APK...")
    run_cmd(["java", "-jar", APKTOOL_JAR, "d", "-o", temp_dir, args.apk])

    # Detect Architecture
    lib_dir = os.path.join(temp_dir, "lib")
    available_archs = os.listdir(lib_dir) if os.path.exists(lib_dir) else []
    
    target_archs = []
    if args.arch == "auto":
        target_archs = available_archs if available_archs else ["arm64-v8a"] # Default to arm64 if no libs
    else:
        target_archs = [args.arch]

    Logger.info(f"Targeting architectures: {', '.join(target_archs)}")

    # Inject Gadgets & Configs
    injected_native = False
    config_content = json.dumps({
        "interaction": {
            "type": "listen",
            "address": "127.0.0.1",
            "port": 27042,
            "on_load": "wait"
        }
    }, indent=2)

    for arch in target_archs:
        arch_lib_dir = os.path.join(lib_dir, arch)
        os.makedirs(arch_lib_dir, exist_ok=True)
        gadget_path = download_frida_gadget(arch, version, arch_lib_dir)
        
        # Create default config file
        config_path = os.path.join(arch_lib_dir, "libfrida-gadget.config.so")
        with open(config_path, "w") as f:
            f.write(config_content)
        Logger.info(f"Added default config for {arch}")

        if args.method in ["native", "auto"]:
            if patch_native_lib(arch_lib_dir):
                injected_native = True

    # Fallback to Smali if native failed or was not requested
    if (args.method == "smali") or (args.method == "auto" and not injected_native):
        Logger.info("Using Smali injection...")
        main_activity = find_main_activity(temp_dir)
        if not main_activity:
            Logger.error("Could not find Main Activity in AndroidManifest.xml")
            sys.exit(1)
        
        Logger.info(f"Found Main Activity: {main_activity}")
        if inject_smali(temp_dir, main_activity):
            Logger.success("Smali injection successful.")
        else:
            Logger.error("Smali injection failed.")
            sys.exit(1)
    else:
        Logger.success("Native injection successful.")

    # Repack APK
    repacked_apk = "repacked.apk"
    Logger.info("Repacking APK...")
    run_cmd(["java", "-jar", APKTOOL_JAR, "b", "-o", repacked_apk, temp_dir])

    # Sign APK
    Logger.info("Signing & Aligning APK with uber-apk-signer...")
    run_cmd(["java", "-jar", UBER_SIGNER_JAR, "--apks", repacked_apk, "--out", "patched_signed"])
    
    # Find the signed APK
    signed_files = os.listdir("patched_signed")
    if signed_files:
        final_apk = os.path.join("patched_signed", signed_files[0])
        shutil.copy(final_apk, args.output)
        Logger.success(f"Successfully created patched APK: {args.output}")
    else:
        Logger.error("Signing failed. No signed APK found in output directory.")

    # Cleanup
    shutil.rmtree(temp_dir)
    os.remove(repacked_apk)
    shutil.rmtree("patched_signed")

if __name__ == "__main__":
    main()
