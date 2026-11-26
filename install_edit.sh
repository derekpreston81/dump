#!/usr/bin/env bash

# Exit immediately if a command exits with a non-zero status
set -e

echo "Fetching the latest version..."
EDIT_VERSION=$(curl -s "https://api.github.com/repos/microsoft/edit/releases/latest" | grep -Po '"tag_name": "v\K[0-9.]+')

# Check if the version was successfully fetched
if [ -z "$EDIT_VERSION" ]; then
    echo "Error: Failed to fetch the latest version."
    exit 1
fi

echo "Downloading Microsoft Edit v${EDIT_VERSION}..."
wget -qO edit.tar.gz "https://github.com/microsoft/edit/releases/latest/download/edit-${EDIT_VERSION}-x86_64-linux-gnu.tar.gz"

echo "Extracting and installing to /usr/local/bin (requires sudo)..."
sudo tar -xf edit.tar.gz -C /usr/local/bin edit

echo "Cleaning up downloaded archive..."
rm -rf edit.tar.gz

echo "Installation complete! Verifying version:"
edit --version
