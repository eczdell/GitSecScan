#!/bin/bash

URL_FILE="urls.txt"
TEMP_DIR="./temp_audit"
mkdir -p "$TEMP_DIR"

PATTERNS="eval|base64_decode|exec|shell_exec|system|passthru|curl_exec"

echo "Starting security audit on URLs from $URL_FILE"
echo

while IFS= read -r url
do
  echo "Checking: $url"
  filename=$(basename "$url")
  filepath="$TEMP_DIR/$filename"

  if curl -sSfL "$url" -o "$filepath"; then
    echo "Downloaded to $filepath"

    matches=$(grep -E -n "$PATTERNS" "$filepath" || true)

    if [ -z "$matches" ]; then
      echo "No suspicious patterns found."
    else
      echo "Suspicious patterns found:"
      echo "$matches"
    fi
  else
    echo "Failed to download $url"
  fi
  echo "------------------------------"
done < "$URL_FILE"

