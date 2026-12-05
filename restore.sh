#!/usr/bin/env bash

set -euo pipefail

# Usage:
#   ./restorefiles.sh <collection-file> [output-directory]
#
# Example:
#   ./restorefiles.sh output.txt restored_project

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "Usage: $0 <collection-file> [output-directory]"
    exit 1
fi

INPUT_FILE="$1"
OUTPUT_ROOT="${2:-.}"

mkdir -p "$OUTPUT_ROOT"

current_file=""
temp_file=""

while IFS= read -r line; do

    # Detect file path header
    if [[ "$line" =~ ^FILE\ PATH:\ (.*)$ ]]; then

        # Close previous file
        if [[ -n "$temp_file" && -n "$current_file" ]]; then
            mkdir -p "$(dirname "$OUTPUT_ROOT/$current_file")"
            mv "$temp_file" "$OUTPUT_ROOT/$current_file"
        fi

        current_file="${BASH_REMATCH[1]}"
        temp_file="$(mktemp)"
        skip_next=1
        continue
    fi

    # Skip separator lines
    if [[ "$line" =~ ^=+$ ]]; then
        continue
    fi

    # Skip blank line immediately after header
    if [[ "${skip_next:-0}" -eq 1 ]]; then
        if [[ -z "$line" ]]; then
            skip_next=0
            continue
        fi
        skip_next=0
    fi

    # Write content
    if [[ -n "$current_file" ]]; then
        echo "$line" >> "$temp_file"
    fi

done < "$INPUT_FILE"

# Save last file
if [[ -n "$temp_file" && -n "$current_file" ]]; then
    mkdir -p "$(dirname "$OUTPUT_ROOT/$current_file")"
    mv "$temp_file" "$OUTPUT_ROOT/$current_file"
fi

echo "Files restored under: $OUTPUT_ROOT"
