#!/bin/bash
# Downloads APKs via apkeep from APKPure, extracts from XAPK if needed
set -e

OUTDIR="$HOME/Desktop/claude-projects/apk-analyzer/apks"
TMPDIR=$(mktemp -d)

# Batch 1: 10 apps across categories
declare -A APPS=(
    ["paytm"]="com.paytm.android"
    ["cred"]="com.dreamplug.androidapp"
    ["swiggy"]="in.swiggy.android"
    ["blinkit"]="com.grofers.customerapp"
    ["flipkart"]="com.flipkart.android"
    ["groww"]="com.nextbillion.groww"
    ["truecaller"]="com.truecaller"
    ["whatsapp"]="com.whatsapp"
    ["ola"]="com.olacabs.customer"
    ["instagram"]="com.instagram.android"
)

echo "Downloading ${#APPS[@]} APKs to $OUTDIR"
echo "Temp dir: $TMPDIR"
echo ""

for name in "${!APPS[@]}"; do
    pkg="${APPS[$name]}"
    echo "--- Downloading $name ($pkg)..."

    if apkeep -a "$pkg" -d apk-pure -o 'acknowledge_dangers=true' "$TMPDIR" 2>&1; then
        # Find the downloaded file
        downloaded=$(find "$TMPDIR" -name "${pkg}.*" -type f | head -1)

        if [[ "$downloaded" == *.xapk ]]; then
            echo "  Extracting APK from XAPK..."
            # Extract the main APK from the XAPK (which is a zip)
            main_apk=$(unzip -l "$downloaded" 2>/dev/null | grep -o "${pkg}\.apk" | head -1)
            if [ -n "$main_apk" ]; then
                unzip -o -j "$downloaded" "$main_apk" -d "$OUTDIR" 2>/dev/null
                mv "$OUTDIR/$main_apk" "$OUTDIR/${name}.apk" 2>/dev/null || true
                echo "  OK -> ${name}.apk"
            else
                # Try extracting any base APK
                base_apk=$(unzip -l "$downloaded" 2>/dev/null | grep -oE '[^ ]+\.apk' | head -1)
                if [ -n "$base_apk" ]; then
                    unzip -o -j "$downloaded" "$base_apk" -d "$OUTDIR" 2>/dev/null
                    mv "$OUTDIR/$(basename $base_apk)" "$OUTDIR/${name}.apk" 2>/dev/null || true
                    echo "  OK -> ${name}.apk (from $base_apk)"
                else
                    echo "  WARN: Could not find APK inside XAPK"
                fi
            fi
            rm -f "$downloaded"
        elif [[ "$downloaded" == *.apk ]]; then
            mv "$downloaded" "$OUTDIR/${name}.apk"
            echo "  OK -> ${name}.apk"
        else
            echo "  WARN: Unknown format: $downloaded"
        fi
    else
        echo "  FAILED to download $name"
    fi
    echo ""
done

rm -rf "$TMPDIR"

echo "=== Done ==="
ls -lh "$OUTDIR"/*.apk 2>/dev/null || echo "No APKs downloaded"
