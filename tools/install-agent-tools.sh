#!/usr/bin/env bash
# Optional helper to install external media/PDF (and optionally ClamAV) tools
# auto-discovered by the CES content-moderation agent (--agent build).
#
# Built-in (zero extra packages needed):
#   - Pure-C++ bounded ZIP / GZIP extraction (Crypto++ Inflator/Gunzip)
#   - Inline multimodal vision (PNG / JPEG / GIF / WebP <= 4 MiB)
#
# Installed by default (lightweight, zero resident RAM):
#   - ffmpeg + ffprobe : 3x2 video keyframe sheets, image resize (>4 MiB), 256-bit dHash
#   - poppler-utils    : pdftotext + pdftoppm (2x2 PDF page renders)
#
# Optional (--with-clamav, uses ~1.5 GiB resident RAM for clamd):
#   - clamav + clamav-daemon + clamdscan : 0-token signature AV scanning
#
# Usage:
#   ./tools/install-agent-tools.sh               # ffmpeg + poppler-utils (recommended)
#   ./tools/install-agent-tools.sh --with-clamav # also install ClamAV daemon (~1.5 GiB RAM)

set -euo pipefail

WITH_CLAMAV=false
for arg in "$@"; do
  case "$arg" in
    --with-clamav) WITH_CLAMAV=true ;;
    --minimal)     WITH_CLAMAV=false ;;
    -h|--help)
      sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (use --with-clamav or --help)" >&2
      exit 2
      ;;
  esac
done

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
  else
    echo "Please run as root (or install sudo) to install system packages." >&2
    exit 1
  fi
fi

if command -v apt-get >/dev/null 2>&1; then
  echo "==> Installing CES agent extractors via apt-get..."
  PKGS=(ffmpeg poppler-utils)
  if [ "$WITH_CLAMAV" = true ]; then
    PKGS+=(clamav clamav-daemon clamdscan)
  fi
  $SUDO apt-get update -qq
  DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y --no-install-recommends "${PKGS[@]}"
  if [ "$WITH_CLAMAV" = true ]; then
    echo "==> Updating ClamAV signatures & starting clamd (resident daemon)..."
    $SUDO systemctl stop clamav-freshclam 2>/dev/null || true
    $SUDO freshclam || true
    $SUDO systemctl enable --now clamav-freshclam 2>/dev/null || true
    $SUDO systemctl enable --now clamav-daemon 2>/dev/null || true
  fi
elif command -v dnf >/dev/null 2>&1; then
  echo "==> Installing CES agent extractors via dnf..."
  PKGS=(ffmpeg poppler-utils)
  [ "$WITH_CLAMAV" = true ] && PKGS+=(clamav clamd clamav-update)
  $SUDO dnf install -y "${PKGS[@]}"
  if [ "$WITH_CLAMAV" = true ]; then
    $SUDO freshclam || true
    $SUDO systemctl enable --now clamd@scan 2>/dev/null || $SUDO systemctl enable --now clamav-daemon 2>/dev/null || true
  fi
elif command -v pacman >/dev/null 2>&1; then
  echo "==> Installing CES agent extractors via pacman..."
  PKGS=(ffmpeg poppler)
  [ "$WITH_CLAMAV" = true ] && PKGS+=(clamav)
  $SUDO pacman -S --needed --noconfirm "${PKGS[@]}"
  if [ "$WITH_CLAMAV" = true ]; then
    $SUDO freshclam || true
    $SUDO systemctl enable --now clamav-daemon 2>/dev/null || true
  fi
else
  echo "Unsupported package manager. Install manually: ffmpeg, poppler-utils (optional: clamav)." >&2
  exit 1
fi

echo ""
echo "==> Installed tool check:"
for bin in ffmpeg ffprobe pdftotext pdftoppm clamdscan clamscan; do
  if p="$(command -v "$bin" 2>/dev/null)"; then
    printf "  [OK]   %-10s -> %s\n" "$bin" "$p"
  else
    printf "  [skip] %-10s (not installed)\n" "$bin"
  fi
done
echo "Done. Restart ces to pick up newly installed extractors."
