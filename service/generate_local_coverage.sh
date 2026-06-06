#!/usr/bin/env bash

set -e
shopt -s globstar
if [ -z "${ANDROID_BUILD_TOP}" ]
then
    printf "ANDROID_BUILD_TOP is not set. Please source the android env:\n\tsource build/envsetup.sh\n"
    false
fi
if [ ! -f "${ANDROID_BUILD_TOP}/out/host/linux-x86/framework/jacoco-cli.jar" ]
then
    printf "You need to build jacoco-cli in order to run coverage tool:\n\tm jacoco-cli\n"
    false
fi

# Build test independently, to prevent spamming logs in the terminal if it doesn't build
m ServiceBluetoothRoboTests

# Ensure we have jacocoagent.jar from Maven Central (to avoid classloader conflicts with non-relocated ASM in AOSP build)
JACOCO_AGENT_MAVEN_PATH="${ANDROID_BUILD_TOP}/out/host/linux-x86/framework/jacocoagent-maven-0.8.14.jar"
if [ ! -f "${JACOCO_AGENT_MAVEN_PATH}" ]
then
    printf "Downloading jacocoagent from Maven Central...\n"
    curl -Lo "${JACOCO_AGENT_MAVEN_PATH}" https://repo1.maven.org/maven2/org/jacoco/org.jacoco.agent/0.8.14/org.jacoco.agent-0.8.14-runtime.jar
fi

# Setup tmp folder
COVERAGE_TMP_FOLDER=/tmp/coverage_robolectric
rm -rf ${COVERAGE_TMP_FOLDER}
mkdir -p ${COVERAGE_TMP_FOLDER}/com/android/server/

# Run test + collect coverage
script -q -c 'atest ServiceBluetoothRoboTests -- \
  --jacocoagent-path '"${JACOCO_AGENT_MAVEN_PATH}"' \
  --coverage --coverage-toolchain JACOCO \
  --test-arg com.android.tradefed.testtype.IsolatedHostTest:java-flags:-Dorg.robolectric.packagesToNotAcquire=org.jacoco' \
  "${COVERAGE_TMP_FOLDER}/atest_log"
# This no longer work, keeping it as a comment for futur reference
# --jacocoagent-path gs://tradefed_test_resources/teams/code_coverage/jacocoagent.jar

# "Atest results and logs directory: /tmp/path<CR><LF>" -> "/tmp/path"
COVERAGE_COLLECTED=$(rg 'Atest results and logs directory:' ${COVERAGE_TMP_FOLDER}/atest_log | cut -d ':' -f 2 | tr -d '\r' | xargs)

# Link source into the tmp folder
ln -s "${ANDROID_BUILD_TOP}"/packages/modules/Bluetooth/service/src ${COVERAGE_TMP_FOLDER}/com/android/server/bluetooth

# Extract class coverage and delete unwanted class for the report
unzip "${ANDROID_HOST_OUT}"/testcases/ServiceBluetoothRoboTests/ServiceBluetoothRoboTests.jar "com/android/server/bluetooth*" -d ${COVERAGE_TMP_FOLDER}/ServiceBluetoothRobo_unzip
# shellcheck disable=SC2046
rm -rf $(find ${COVERAGE_TMP_FOLDER}/ServiceBluetoothRobo_unzip -iname "*test*")
rm -rf $(find ${COVERAGE_TMP_FOLDER}/ServiceBluetoothRobo_unzip -iname "*SystemServiceMessage*")
# shellcheck disable=SC2016
rm -rf ${COVERAGE_TMP_FOLDER}/ServiceBluetoothRobo_unzip/com/android/server/bluetooth/'BluetoothAdapterState$waitForState$3$invokeSuspend$$inlined$filter$1.class'
# shellcheck disable=SC2016
rm -rf ${COVERAGE_TMP_FOLDER}/ServiceBluetoothRobo_unzip/com/android/server/bluetooth/'BluetoothAdapterState$waitForState$3$invokeSuspend$$inlined$filter$1$2.class'
# shellcheck disable=SC2016
rm -rf ${COVERAGE_TMP_FOLDER}/ServiceBluetoothRobo_unzip/com/android/server/bluetooth/'BluetoothAdapterState$waitForState$3$invokeSuspend$$inlined$filter$1$2$1.class'
rm -rf ${COVERAGE_TMP_FOLDER}/ServiceBluetoothRobo_unzip/com/android/server/bluetooth/R.class

# Generate report:
# You may want to run "m jacoco-cli" if above command failed
java -jar "${ANDROID_BUILD_TOP}"/out/host/linux-x86/framework/jacoco-cli.jar report "${COVERAGE_COLLECTED}"/log/**/*.ec --classfiles ${COVERAGE_TMP_FOLDER}/ServiceBluetoothRobo_unzip --html ${COVERAGE_TMP_FOLDER}/coverage --name coverage.html --sourcefiles ${COVERAGE_TMP_FOLDER}

# Start python server and expose URL
printf "Url to connect to the coverage \033[32m http://%s:8000 \033[0m\n" "$(hostname)"
python3 -m http.server --directory ${COVERAGE_TMP_FOLDER}/coverage
