#!/usr/bin/env bash

set -e
shopt -s globstar

if [ -z "${ANDROID_BUILD_TOP}" ]; then
    printf "ANDROID_BUILD_TOP is not set. Please source the android env:\n\tsource build/envsetup.sh\n"
    exit 1
fi

# Build test independently, to prevent spamming logs in the terminal if it doesn't build
printf "Building ServiceBluetoothRoboTests first\n"
m ServiceBluetoothRoboTests

# Setup temporary folder
COVERAGE_TMP_FOLDER="/tmp/coverage_robolectric"
rm -rf "${COVERAGE_TMP_FOLDER}"
mkdir -p "${COVERAGE_TMP_FOLDER}/com/android/server/"

# Ensure we have jacocoagent.jar from Maven Central
JACOCO_AGENT_MAVEN_PATH="${COVERAGE_TMP_FOLDER}/jacocoagent-maven-0.8.14.jar"
if [ ! -f "${JACOCO_AGENT_MAVEN_PATH}" ]; then
    printf "Downloading jacocoagent from Maven Central...\n"
    curl -Lo "${JACOCO_AGENT_MAVEN_PATH}" https://repo1.maven.org/maven2/org/jacoco/org.jacoco.agent/0.8.14/org.jacoco.agent-0.8.14-runtime.jar
fi

# Run test + collect coverage
script -q -e -c "atest ServiceBluetoothRoboTests -- \
  --jacocoagent-path '${JACOCO_AGENT_MAVEN_PATH}' \
  --coverage --coverage-toolchain JACOCO \
  --test-arg com.android.tradefed.testtype.IsolatedHostTest:java-flags:-Dorg.robolectric.packagesToNotAcquire=org.jacoco" \
    "${COVERAGE_TMP_FOLDER}/atest_log"

# Streamlined extraction: awk finds the line and prints the last column ($NF), tr removes carriage returns
COVERAGE_COLLECTED=$(awk '/Atest results and logs directory:/ {print $NF}' "${COVERAGE_TMP_FOLDER}/atest_log" | tr -d '\r')

# Link source into the tmp folder
ln -s "${ANDROID_BUILD_TOP}/packages/modules/Bluetooth/service/src" "${COVERAGE_TMP_FOLDER}/com/android/server/bluetooth"

# Extract class coverage
unzip -q "${ANDROID_HOST_OUT}/testcases/ServiceBluetoothRoboTests/ServiceBluetoothRoboTests.jar" "com/android/server/bluetooth*" -d "${COVERAGE_TMP_FOLDER}/ServiceBluetoothRobo_unzip"

must_delete() {
    find "$1" -iname "$2" | grep -q . || {
        printf "ERROR: Obsolete cleanup for '$2'. Please remove this line.\n"
        exit 1
    }
    find "$1" -iname "$2" -exec rm -rf {} +
}

BASE="${COVERAGE_TMP_FOLDER}/ServiceBluetoothRobo_unzip"
BT="${BASE}/com/android/server/bluetooth"

must_delete "$BASE" "*test*"
must_delete "$BT" 'BluetoothAdapterState$waitForState$3$invokeSuspend$$inlined$filter$1.class'
must_delete "$BT" 'BluetoothAdapterState$waitForState$3$invokeSuspend$$inlined$filter$1$2.class'
must_delete "$BT" 'BluetoothAdapterState$waitForState$3$invokeSuspend$$inlined$filter$1$2$1.class'

JACOCO_CLI="${ANDROID_BUILD_TOP}/out/host/linux-x86/framework/jacoco-cli.jar"
if [ ! -f "${JACOCO_CLI}" ]; then
    printf "Building jacoco-cli in order to run coverage tool...\n"
    m jacoco-cli
fi

# Generate report
java -jar "${JACOCO_CLI}" \
    report "${COVERAGE_COLLECTED}"/log/**/*.ec \
    --classfiles "${COVERAGE_TMP_FOLDER}/ServiceBluetoothRobo_unzip" \
    --html "${COVERAGE_TMP_FOLDER}/coverage" \
    --name coverage.html \
    --sourcefiles "${COVERAGE_TMP_FOLDER}"

# Hack: Inject advanced CSS for a modern dashboard look
CSS_FILE="${COVERAGE_TMP_FOLDER}/coverage/jacoco-resources/report.css"
if [ -f "$CSS_FILE" ]; then
    cat <<'EOF' >>"$CSS_FILE"

/* --- Unified Advanced Dashboard Theme --- */

/* 1. Global Reset & Layout */
body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif !important;
    background-color: #f4f6f9 !important;
    color: #333 !important;
    padding: 30px !important;
    max-width: 1200px !important;
    margin: 0 auto !important;
}

/* 2. Page Elements (Headers & Links) */
h1 {
    font-size: 32px !important;
    font-weight: 700 !important;
    color: #2c3e50 !important;
    margin-bottom: 30px !important;
}
a, a:visited {
    color: #3498db !important;
    text-decoration: none !important;
    font-weight: 500 !important;
}
a:hover {
    color: #2980b9 !important;
    text-decoration: underline !important;
}

/* 3. Main Coverage Table Card */
table.coverage {
    background-color: white !important;
    border-collapse: separate !important;
    border-spacing: 0 !important;
    border-radius: 12px !important;
    box-shadow: 0 8px 30px rgba(0,0,0,0.06) !important;
    overflow: hidden !important;
    width: 100% !important;
    margin-bottom: 30px !important;
}

/* 4. Table Header Styling */
table.coverage thead td {
    background-color: #f8fafc !important;
    color: #64748b !important;
    font-weight: 600 !important;
    text-transform: uppercase !important;
    font-size: 11px !important;
    letter-spacing: 1px !important;
    padding: 18px 12px !important;
    border-bottom: 2px solid #e2e8f0 !important;
}

/* 5. Table Body Styling */
table.coverage tbody tr td {
    padding: 14px 12px !important;
    border-bottom: 1px solid #f1f5f9 !important;
    font-size: 14px !important;
}
table.coverage tbody tr:hover {
    background-color: #f8fafc !important;
}

/* Style the Total row */
table.coverage tfoot tr, table.coverage tfoot td, tr.total {
    background-color: #e2e8f0 !important;
    font-weight: 700 !important;
}

/* 6. Advanced Progress Bars */
.bar {
    border-radius: 10px !important;
    height: 14px !important;
    background-color: #f1f5f9 !important;
    overflow: hidden;
    position: relative;
    box-shadow: inset 0 2px 4px rgba(0,0,0,0.02) !important;
    min-width: 80px !important; /* Ensure bars always have enough width */
}
.redbar, .greenbar {
    border-radius: 10px !important;
    height: 100% !important;
    position: absolute;
    top: 0;
    left: 0;
    box-shadow: 0 2px 4px rgba(0,0,0,0.05) !important;
}
.greenbar {
    background: linear-gradient(90deg, #2ecc71, #27ae60) !important;
}
.redbar {
    background: linear-gradient(90deg, #e74c3c, #c0392b) !important;
}

/* 7. Icon Overhauls */
.el_package, .el_class, .el_method {
    background-image: none !important;
    position: relative;
    padding-left: 28px !important;
}
.el_package::before, .el_class::before, .el_method::before {
    position: absolute;
    left: 4px;
    top: 50%;
    transform: translateY(-50%);
    font-size: 16px;
}
.el_package::before { content: "📁"; color: #3498db; }
.el_class::before { content: "📄"; color: #7f8c8d; }
.el_method::before { content: "⚙️"; color: #f1c40f; }

/* 8. Footer & Other Elements */
.footer {
    padding: 20px 0 !important;
    font-size: 12px !important;
    color: #7f8c8d !important;
    text-align: right;
    border-top: 1px solid #e2e8f0;
}
EOF
fi

# Hack: Modify the main dashboard so clicking a package opens the Source Files view by default
sed -i 's|/index\.html" class="el_package"|/index.source.html" class="el_package"|g' "${COVERAGE_TMP_FOLDER}/coverage/index.html"

# Start python server and expose URL
printf "Url to connect to the coverage \033[32m http://%s:8000 \033[0m\n" "$(hostname)"
python3 -m http.server --directory "${COVERAGE_TMP_FOLDER}/coverage"
