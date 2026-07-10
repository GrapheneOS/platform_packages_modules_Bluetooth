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

# Start python server and expose URL
printf "Url to connect to the coverage \033[32m http://%s:8000 \033[0m\n" "$(hostname)"
python3 -m http.server --directory "${COVERAGE_TMP_FOLDER}/coverage"
