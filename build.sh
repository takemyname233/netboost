#!/bin/sh
set -eu

# Toolchain root. Override NETBOOST_TOOLS if your JDK/Android tools live elsewhere.
TOOLS=${NETBOOST_TOOLS:-/root/.cache/netboost/tools}
JAVA=$TOOLS/jdk/bin/java
JAVAC=$TOOLS/jdk/bin/javac
JAR=$TOOLS/jdk/bin/jar
AAPT2=$TOOLS/ubuntu/usr/bin/aapt2
ZIPALIGN=$TOOLS/ubuntu/usr/bin/zipalign
ANDROID=${NETBOOST_ANDROID_JAR:-$TOOLS/platform33/android-13/android.jar}
D8=${NETBOOST_D8_JAR:-$TOOLS/buildtools/android-15/lib/d8.jar}
APKSIGNER=${NETBOOST_APKSIGNER_JAR:-$TOOLS/buildtools/android-15/lib/apksigner.jar}
export LD_LIBRARY_PATH="$TOOLS/ubuntu/usr/lib:$TOOLS/ubuntu/usr/lib/aarch64-linux-gnu:$TOOLS/ubuntu/usr/lib/aarch64-linux-gnu/android"
export PATH="$TOOLS/jdk/bin:$PATH"

PROJECT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$PROJECT"

# Signing material is intentionally not committed. Supply it through the environment.
KS=${NETBOOST_KEYSTORE:-keystore/netboost.jks}
ALIAS=${NETBOOST_KEY_ALIAS:-netboost}
if [ ! -f "$KS" ]; then
  echo "ERROR: signing keystore not found: $KS" >&2
  echo "Set NETBOOST_KEYSTORE to a release keystore, or pass an existing path." >&2
  exit 2
fi
: "${NETBOOST_KEYSTORE_PASS:?Set NETBOOST_KEYSTORE_PASS to the keystore password}"
if [ -z "${NETBOOST_KEY_PASS:-}" ]; then NETBOOST_KEY_PASS=$NETBOOST_KEYSTORE_PASS; fi
export NETBOOST_KEYSTORE_PASS NETBOOST_KEY_PASS

rm -rf build gen obj
mkdir -p build/dex gen obj

echo "[1/7] compile resources"
"$AAPT2" compile --dir res -o build/resources.zip

echo "[2/7] link resources and manifest"
"$AAPT2" link --manifest AndroidManifest.xml -I "$ANDROID" --java gen -o build/unsigned.apk build/resources.zip

echo "[3/7] compile Java"
find gen src -name '*.java' > build/sources.txt
"$JAVAC" --release 8 -encoding UTF-8 -classpath "$ANDROID" -d obj @build/sources.txt

echo "[4/7] dex"
"$JAR" cf build/classes.jar -C obj .
"$JAVA" -cp "$D8" com.android.tools.r8.D8 --release --min-api 23 --lib "$ANDROID" --output build/dex build/classes.jar

echo "[5/7] assemble APK"
python3 - <<'EOF'
import zipfile
src = 'build/unsigned.apk'
dst = 'build/unaligned.apk'
with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED) as zout:
    for item in zin.infolist():
        zout.writestr(item, zin.read(item.filename))
    zout.write('build/dex/classes.dex', 'classes.dex')
EOF
"$ZIPALIGN" -f 4 build/unaligned.apk build/aligned.apk

echo "[6/7] sign"
"$JAVA" -jar "$APKSIGNER" sign --ks "$KS" --ks-key-alias "$ALIAS" \
  --ks-pass env:NETBOOST_KEYSTORE_PASS --key-pass env:NETBOOST_KEY_PASS \
  --out build/NetBoost-1.0.0.apk build/aligned.apk

echo "[7/7] verify"
"$JAVA" -jar "$APKSIGNER" verify --verbose --print-certs build/NetBoost-1.0.0.apk | head -16
"$ZIPALIGN" -c -v 4 build/NetBoost-1.0.0.apk > build/zipalign-check.txt
tail -2 build/zipalign-check.txt
"$AAPT2" dump badging build/NetBoost-1.0.0.apk | grep -E "^(package|sdkVersion|targetSdkVersion|application-label|application-icon|launchable-activity|uses-permission)" | head -20
ls -lh build/NetBoost-1.0.0.apk
