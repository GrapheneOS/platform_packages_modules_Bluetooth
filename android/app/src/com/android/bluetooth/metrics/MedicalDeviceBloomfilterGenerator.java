/*
 * Copyright (C) 2023 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.bluetooth.metrics;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

/** Class to generate a medical device bloomfilter */
public class MedicalDeviceBloomfilterGenerator {

    public static final String BLOOM_FILTER_DEFAULT =
            "01070000003C2342E346D850C5C5FC3505D"
                    + "4827AA68AC9242CDDAD601BBBC410D18038"
                    + "8000F302C228021DC7240E8015111552A64"
                    + "A56D88D5B1D3361AAD1009D52CB100DAC0A"
                    + "6012F4106055D516640B79E3669E998E4C3"
                    + "16ED917060147388180421C269894606994"
                    + "014621C1107ADA07A2240AC1024CBA05314"
                    + "2C1AA8F1357A292144EFA9749282B0208C5"
                    + "EE5320463EC10C182B8A6090AFA1063D711"
                    + "A0005921080A055014980212E6420A40B27"
                    + "8D13D554C56100897C0628204018780048C"
                    + "99D0F66402D6B8F12F897239B8006F281E9"
                    + "C80CAEE481418383D48A43E2DA65611B8D0"
                    + "79441282E8102CD704AC94D7B6614E1703C"
                    + "506901E1240D233131CEA0E153804941504"
                    + "A084B506621D419153888AF0C6C41A41122"
                    + "068EC40BB1F02200979E052115C483CC580"
                    + "D75E043504634B609B7B32C1140C24F0C44"
                    + "DFDCE0A35848559C1C96166311A33BA1390"
                    + "07C8110278A0D106898C858464A200071EE"
                    + "4AEF540DBAA4F61C22AC26201538A164B0C"
                    + "914D3016620347058B8B7E9808202900A16"
                    + "D86D99389C1895528981155A20B6C87EA38"
                    + "04B809585EA920DF03E69623E8090390A01"
                    + "E829E4C2FE188B256010B15A21048DB8909"
                    + "608B351043ED45C08E73516B4B5019981C7"
                    + "D62A869A44BA5CE023100C3AE4200338821"
                    + "5821803143F00101241B4203508";

    /** Provide byte[] version of a given string */
    public static byte[] hexStringToByteArray(String s) {
        int len = s.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] =
                    (byte)
                            ((Character.digit(s.charAt(i), 16) << 4)
                                    + Character.digit(s.charAt(i + 1), 16));
        }
        return data;
    }

    /** Generate bloom filter file given filePath */
    public static void generateDefaultBloomfilter(String filePath) throws IOException {
        File outputFile = new File(filePath);
        outputFile.createNewFile(); // if file already exists will do nothing
        FileOutputStream fos = new FileOutputStream(filePath);
        fos.write(hexStringToByteArray(BLOOM_FILTER_DEFAULT));
        fos.close();
    }
}
