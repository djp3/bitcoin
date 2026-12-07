#!/bin/zsh

echo "This script fetches and verifies origin/master but never merges it; merge it into djp3_local yourself first."

set -euo pipefail

# --- Constants ---
# Repository root. This script lives at <repo>/contrib/djp3/; :A resolves
# symlinks first, so a link to it from elsewhere still finds the tree.
PROJECT_DIR="${0:A:h:h:h}"
BUILD_DIR="build"
CMAKE_LOG="cmake.conf.djp3"
CORES=$(sysctl -n hw.ncpu)
APP_SOURCE="build/dist/Bitcoin-Qt.app"   # self-contained bundle from the deploy target
APP_DEST="/Applications/Bitcoin-Qt.app"
BRANCH="djp3_local"
# Extra arguments for verify-commits.py, e.g. (--clean-merge 30) to bound the
# clean-merge check to recent merges. Empty = the script's defaults (checks everything).
VERIFY_COMMITS_ARGS=()
# Homebrew packages the build needs. They are installed if missing and upgraded every run.
PACKAGES=(cmake boost pkg-config libevent lld llvm qt qrencode zeromq graphviz capnp)
# Where brew-verify.py keeps extracted bottles between runs (matched by upstream's /*build* ignore rule).
BREW_VERIFY_DIR="build-brew-verify"
# 1 = also verify every installed runtime dependency of PACKAGES (what the self-contained bundle ships). 0 = PACKAGES only.
BREW_VERIFY_DEPS=1

# --- Helper Functions ---
function info() {
  echo "\033[1;34m[INFO]\033[0m $1"
}

function warn() {
  echo "\033[1;33m[WARN]\033[0m $1"
}

function error() {
  echo "\033[1;31m[ERROR]\033[0m $1"
}

# Abort on the first failing command and say where it happened.
trap 'error "Aborting: command failed at line $LINENO."' ERR

function check_brew_installed() {
  if ! command -v brew >/dev/null; then
    error "Homebrew is not installed. Please install it first."
    exit 1
  fi
}

function install_dependencies() {
  info "Updating Homebrew"
  brew update || { error "brew update failed."; exit 1; }

  info "Installing dependencies..."
  local total=${#PACKAGES[@]}
  local count=1

  for pkg in "${PACKAGES[@]}"; do
    if ! brew ls --versions "$pkg" >/dev/null; then
      info "* Installing $pkg... ($count/$total)"
      brew install "$pkg"
    else
      info "* $pkg already installed. ($count/$total)"
    fi
    count=$((count + 1))
  done

  info "Upgrading dependencies to the current Homebrew bottles"
  brew upgrade "${PACKAGES[@]}" || { error "brew upgrade failed."; exit 1; }
}

function clean_old_build() {
  if [ -d "$BUILD_DIR" ]; then
    local mod_time=$(stat -f %m "$BUILD_DIR")
    local current_time=$(date +%s)
    local age=$((current_time - mod_time))

    if [ $age -ge 86400 ]; then
      warn "** Removing old build directory (older than 24 hours)"
      rm -rf "$BUILD_DIR"
    else
      info "** Keeping recent build directory (less than 24 hours old)"
    fi
  else
    info "** Build directory does not exist"
  fi
}

function configure_build() {
  info "Configuring build with CMake"

#	•	Xcode’s Clang automatically knows where Apple’s SDK headers are.
#	•	Homebrew’s Clang does not — it’s “vanilla” Clang.
#	•	You have to explicitly wire in macOS SDK paths with -isysroot.

  cmake -B "$BUILD_DIR" -LH \
    -DCMAKE_C_COMPILER="$(brew --prefix llvm)/bin/clang" \
    -DCMAKE_CXX_COMPILER="$(brew --prefix llvm)/bin/clang++" \
    -DCMAKE_OSX_SYSROOT=$(xcrun --sdk macosx --show-sdk-path) \
    -DCMAKE_CXX_FLAGS="-isysroot $(xcrun --sdk macosx --show-sdk-path)" \
    -DCMAKE_C_FLAGS="-isysroot $(xcrun --sdk macosx --show-sdk-path)" \
    -DCMAKE_PREFIX_PATH="$(brew --prefix zeromq)" \
    -DWITH_ZMQ=ON \
    -DBUILD_GUI=ON 2>&1 | pv -l -s 520 -f > "$CMAKE_LOG"
}

function build_project() {
  info "Building with $CORES threads"
  cmake --build "$BUILD_DIR" -j "$CORES"
}

function test_project() {
  info "Running tests"
  ctest --test-dir "$BUILD_DIR" -j "$CORES"
}

function package_project() {
  info "Packaging project (if deploy target is available)"
  if cmake --build "$BUILD_DIR" --target help | grep "deploy" >/dev/null; then
    # The bundle executable and the zip are custom-command outputs with no file
    # dependency on the freshly built bitcoin-qt, so CMake never refreshes them
    # once they exist. Remove them so the deploy step rebuilds from this build.
    rm -rf "$BUILD_DIR/Bitcoin-Qt.app/Contents/MacOS" "$BUILD_DIR/dist" "$BUILD_DIR/bitcoin-macos-app.zip"
    cmake --build "$BUILD_DIR" --target deploy
  else
    warn "No 'deploy' target found. Skipping packaging step."
  fi
}

# --- Install to /Applications if build succeeded ---
function install_package() {
  local app_exe="$APP_SOURCE/Contents/MacOS/Bitcoin-Qt"

  if [ ! -x "$app_exe" ]; then
    error "No executable at $app_exe; refusing to install a hollow bundle. $APP_DEST left untouched."
    exit 1
  fi

  # The bundle must carry the binary this run just built, not a stale one.
  local built_version bundle_version
  built_version=$("$BUILD_DIR/bin/bitcoin-qt" -version | head -1)
  bundle_version=$("$app_exe" -version | head -1)
  if [ "$built_version" != "$bundle_version" ]; then
    error "Bundle reports '$bundle_version' but this build produced '$built_version'; refusing to install a stale bundle. $APP_DEST left untouched."
    exit 1
  fi

  echo "[INFO] Installing Bitcoin-Qt.app to $APP_DEST..."

  if [ -d "$APP_DEST" ]; then
      echo "[INFO] Removing existing version from /Applications"
      rm -rf "$APP_DEST"
  fi

  # Copy rather than move so the deploy outputs stay intact for CMake and for inspection.
  ditto "$APP_SOURCE" "$APP_DEST"
  echo "[SUCCESS] $bundle_version installed to $APP_DEST"
}

# --- Fetch upstream, verify its signed-merge chain, and require it merged ---
function verify_upstream() {
  info "Fetching origin"
  git fetch origin || { error "git fetch origin failed."; exit 1; }

  info "Checking that the maintainer keys in contrib/verify-commits/trusted-keys are in your keyring"
  local missing=0
  for fpr in $(cat contrib/verify-commits/trusted-keys); do
    if ! gpg --list-keys "$fpr" >/dev/null 2>&1; then
      error "Missing PGP key $fpr. Import it with: curl -fsS https://keys.openpgp.org/vks/v1/by-fingerprint/$fpr | gpg --import"
      missing=1
    fi
  done
  [ "$missing" -eq 0 ] || exit 1

  info "Verifying origin/master with verify-commits.py (walks every merge back to the trusted root; this takes a while)"
  ./contrib/verify-commits/verify-commits.py "${VERIFY_COMMITS_ARGS[@]}" origin/master \
    || { error "verify-commits.py rejected origin/master. Do not merge or build it until this is understood."; exit 1; }

  local current
  current=$(git branch --show-current)
  if [ "$current" != "$BRANCH" ]; then
    error "Checked-out branch is '$current', expected '$BRANCH'."
    exit 1
  fi
  if ! git merge-base --is-ancestor origin/master "$BRANCH"; then
    local behind
    behind=$(git rev-list --count "$BRANCH..origin/master")
    error "$BRANCH has not merged the verified origin/master ($behind upstream commits missing). Run: git merge origin/master"
    exit 1
  fi
  info "$BRANCH contains the verified origin/master"
}

# --- Verify the installed Homebrew kegs against the bottles Homebrew published ---
function verify_brew() {
  local deps_flag=()
  [ "$BREW_VERIFY_DEPS" = "1" ] && deps_flag=(--deps)
  info "Verifying Homebrew kegs against their published bottles (${BREW_VERIFY_DEPS:+with dependencies, }this takes a few minutes)"
  python3 -I "$PROJECT_DIR/contrib/djp3/brew-verify.py" "${deps_flag[@]}" "$PROJECT_DIR/$BREW_VERIFY_DIR" "${PACKAGES[@]}" \
    || { error "Homebrew integrity check failed; see the lines marked ATTENTION or ERROR above."; exit 1; }
}

# --- Main Execution ---
pushd . >/dev/null

check_brew_installed
cd "$PROJECT_DIR"

install_dependencies
verify_upstream || { error "Upstream verification failed. $APP_DEST left untouched."; exit 1; }
verify_brew     || { error "Homebrew verification failed. $APP_DEST left untouched."; exit 1; }
clean_old_build
configure_build || { error "CMake configure failed. See $PROJECT_DIR/$CMAKE_LOG. $APP_DEST left untouched."; exit 1; }
build_project   || { error "Build failed. $APP_DEST left untouched."; exit 1; }
test_project    || { error "Tests failed. $APP_DEST left untouched."; exit 1; }
package_project || { error "Packaging failed. $APP_DEST left untouched."; exit 1; }
install_package

popd >/dev/null

###########################
#Old Stuff needed in the past

#This is to prefer brew versions of tools, then ones that I've compiled locally, then system, then fink
#export PATH="/usr/local/bin:/Users/djp3/local/bin:/bin:/usr/bin:/sw/bin"

#brew's pkg-config is /usr/local/bin/pkg-config

#export CFLAGS=-O3
#export CXXFLAGS=-O3

#djp3 qt5 is installed by brew: brew info qt
#export PKG_CONFIG_PATH="/usr/local/opt/qt/lib/pkgconfig"
#export QT5_CFLAGS=`pkg-config --cflags Qt5Core Qt5Gui Qt5Network Qt5Widgets`

#export QT5_LIBS=`pkg-config --libs Qt5Core Qt5Gui Qt5Network Qt5Widgets`
#export QT5_LIBS=`pkg-config --libs Qt53DAnimation Qt53DCore Qt53DExtras Qt53DInput Qt53DLogic Qt53DQuick Qt53DQuickAnimation Qt53DQuickExtras Qt53DQuickInput Qt53DQuickRender Qt53DQuickScene2D Qt53DRender Qt5Bluetooth Qt5Charts Qt5Concurrent Qt5Core Qt5DBus Qt5DataVisualization Qt5Designer Qt5Gamepad Qt5Gui Qt5Help Qt5Location Qt5MacExtras Qt5Multimedia Qt5MultimediaWidgets Qt5Network Qt5NetworkAuth Qt5Nfc Qt5OpenGL Qt5Positioning Qt5PositioningQuick Qt5PrintSupport Qt5Purchasing Qt5Qml Qt5Quick Qt5QuickControls2 Qt5QuickTemplates2 Qt5QuickTest Qt5QuickWidgets Qt5RemoteObjects Qt5RepParser Qt5Script Qt5ScriptTools Qt5Scxml Qt5Sensors Qt5SerialBus Qt5SerialPort Qt5Sql Qt5Svg Qt5Test Qt5TextToSpeech Qt5UiPlugin Qt5VirtualKeyboard Qt5WebChannel Qt5WebEngine Qt5WebEngineCore Qt5WebEngineWidgets Qt5WebSockets Qt5WebView Qt5Widgets Qt5Xml Qt5XmlPatterns`

#export QTPLATFORM_CFLAGS=$QT5_CFLAGS
#export QTPLATFORM_LIBS=$QT5_LIBS

#export QT_TEST_CFLAGS=$QT5_CFLAGS
#export QT_TEST_LIBS=$QT5_LIBS

#export QT_TEST_CFLAGS=`pkg-config --cflags Qt5Test`
#export QT_TEST_LIBS=`pkg-config --libs Qt5Test`
