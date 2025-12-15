"""
Frida gadget patcher for APK.
Requires: Java (OpenJDK 11+).
Optional: Android SDK build-tools (zipalign, apksigner) for alignment/signing.
"""

import subprocess
import shutil
import zipfile
import os
import tempfile
from pathlib import Path
import requests
import xml.etree.ElementTree as ET
from typing import List, Optional

FRIDA_VERSION = "17.0.0"  # Update to latest stable

def get_apk_arches(apk_path: str) -> List[str]:
    """Extract architectures from APK lib/."""
    arches = []
    with zipfile.ZipFile(apk_path) as zf:
        for name in zf.namelist():
            if name.startswith('lib/') and name.endswith('.so'):
                arch = name.split('/')[1]
                if arch not in arches:
                    arches.append(arch)
    return arches

def download_frida_gadget(arch: str, tmp_dir: Path):
    """Download and extract frida-gadget.so for arch."""
    tmp_dir.mkdir(parents=True, exist_ok=True)
    mapping = {
        'armeabi-v7a': 'arm',
        'arm64-v8a': 'arm64',
        'x86': 'x86',
        'x86_64': 'x86_64',
    }
    frida_arch = mapping.get(arch, arch)
    url = f"https://github.com/frida/frida/releases/download/{FRIDA_VERSION}/frida-gadget-{FRIDA_VERSION}-android-{frida_arch}.so.xz"
    resp = requests.get(url)
    resp.raise_for_status()
    xz_path = tmp_dir / f"frida-gadget-{frida_arch}.so.xz"
    with open(xz_path, 'wb') as f:
        f.write(resp.content)
    
    # Unxz (assume xz-utils or python-lzma)
    import lzma
    with lzma.open(xz_path, 'rb') as f_in, open(tmp_dir / f"frida-gadget.so", 'wb') as f_out:
        shutil.copyfileobj(f_in, f_out)
    return tmp_dir / "frida-gadget.so"

def patch_frida(apk_path: str, output_apk: str, frida_script: Optional[str] = None, keystore: Optional[str] = None):
    """Patch Frida gadget into APK."""
    tmp_dir = Path(tempfile.mkdtemp(prefix="apk_frida_"))
    decompiled = tmp_dir / "decompiled"
    
    # Download apktool
    apktool_jar = tmp_dir / "apktool_2.10.0.jar"
    resp = requests.get("https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_2.10.0.jar")
    resp.raise_for_status()
    apktool_jar.write_bytes(resp.content)
    
    # 1. apktool decode
    subprocess.check_call(['java', '-jar', str(apktool_jar), 'd', apk_path, '-f', '-o', str(decompiled)])
    
    # 2. Get arches
    arches = get_apk_arches(apk_path)
    if not arches:
        arches = ['arm64-v8a']  # default
    
    # 3. Download gadgets
    for arch in arches:
        gadget_so = download_frida_gadget(arch, tmp_dir / arch)
        lib_dir = decompiled / "lib" / arch
        lib_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy(gadget_so, lib_dir / "frida-gadget.so")
    
    # 4. Patch main activity SMALI to load gadget
    manifest_path = decompiled / "AndroidManifest.xml"
    # Parse main launcher activity (simplified)
    tree = ET.parse(manifest_path)
    root = tree.getroot()
    namespaces = {'android': 'http://schemas.android.com/apk/res/android'}
    main_activity = None
    for activity_elem in root.findall(".//activity"):
        main_action = activity_elem.find(".//action[@android:name='android.intent.action.MAIN']", namespaces=namespaces)
        launcher_cat = activity_elem.find(".//category[@android:name='android.intent.category.LAUNCHER']", namespaces=namespaces)
        if main_action is not None and launcher_cat is not None:
            main_activity = activity_elem.get("{http://schemas.android.com/apk/res/android}name")
            break
    if not main_activity:
        raise ValueError("No main launcher activity found. Check APK manifest.")
    
    # Assume single dex, find smali path
    smali_dir = decompiled / "smali"
    main_smali = smali_dir / (main_activity.replace('.', '/').replace(';', '') + ".smali")
    if not main_smali.exists():
        main_smali = next(smali_dir.rglob(f"*{Path(main_activity).name}.smali"), None)
        if not main_smali:
            raise ValueError("Main activity SMALI not found")
    
    # Patch SMALI: load frida-gadget.so early (constructor or onCreate)
    smali_content = main_smali.read_text()
    if ".method protected constructor <init>()V" in smali_content:
        search = ".method protected constructor <init>()V"
    elif ".method protected onCreate(Landroid/os/Bundle;)V" in smali_content:
        search = ".method protected onCreate(Landroid/os/Bundle;)V"
    else:
        raise ValueError("No suitable method (constructor/onCreate) for Frida loadLibrary patch")
    replace = f'{search}\n    const-string v0, "frida-gadget"\n    invoke-static {{v0}}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V'
    smali_content = smali_content.replace(search, replace, 1)
    main_smali.write_text(smali_content)
    
    # 5. Optional script
    if frida_script:
        assets_dir = decompiled / "assets"
        assets_dir.mkdir(exist_ok=True)
        shutil.copy(frida_script, assets_dir / "frida-script.js")
    
    # 6. apktool build
    built_apk = tmp_dir / "built.apk"
    subprocess.check_call(['java', '-jar', str(apktool_jar), 'b', str(decompiled), '-o', str(built_apk)])
    
    # 7. zipalign (optional)
    aligned_apk = tmp_dir / "aligned.apk"
    try:
        subprocess.check_call(['zipalign', '-p', '-f', '-v', '4', str(built_apk), str(aligned_apk)])
    except FileNotFoundError:
        shutil.copy2(built_apk, aligned_apk)
        print("Warning: zipalign not found (install Android SDK build-tools), skipped alignment.")
    
    # 8. Sign APK (apksigner v2+ or jarsigner v1 fallback)
    final_apk = tmp_dir / "final.apk"
    if keystore:
        # Custom keystore (apksigner only; may prompt for pass)
        try:
            subprocess.check_call(['apksigner', 'sign', '--ks', keystore, str(aligned_apk)])
            shutil.copy2(aligned_apk, final_apk)
            print("Signed with apksigner (custom keystore)")
        except (FileNotFoundError, subprocess.CalledProcessError):
            raise ValueError("apksigner failed for custom keystore. Install SDK build-tools or provide keystore pass.")
    else:
        # Debug keystore
        debug_keystore = Path.home() / ".android" / "debug.keystore"
        if not debug_keystore.exists():
            subprocess.check_call(['keytool', '-genkey', '-v', '-keystore', str(debug_keystore), '-alias', 'androiddebugkey', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '10000', '-dname', 'CN=Android Debug,O=Android,C=US', '-storepass', 'android', '-keypass', 'android'])
        signing_keystore = str(debug_keystore)
        try:
            subprocess.check_call(['apksigner', 'sign', '--ks', signing_keystore, '--ks-key-alias', 'androiddebugkey', '--ks-pass', 'pass:android', str(aligned_apk)])
            shutil.copy2(aligned_apk, final_apk)
            print("Signed with apksigner (v2+)")
        except (FileNotFoundError, subprocess.CalledProcessError):
            print("apksigner unavailable, falling back to jarsigner (v1)...")
            subprocess.check_call([
                'jarsigner',
                '-keystore', signing_keystore,
                '-storepass', 'android',
                '-keypass', 'android',
                '-sigalg', 'SHA256withRSA',
                '-digestalg', 'SHA-256',
                '-signedjar', str(final_apk),
                str(aligned_apk),
                'androiddebugkey'
            ])
            print("Signed with jarsigner (v1 scheme)")
    
    # Rename to output
    shutil.move(final_apk, output_apk)
    shutil.rmtree(tmp_dir)
    
    print(f"Patched APK saved to {output_apk}")
