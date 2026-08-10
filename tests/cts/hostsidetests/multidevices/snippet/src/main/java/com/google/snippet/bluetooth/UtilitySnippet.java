/*
 * Copyright (C) 2026 The Android Open Source Project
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

package com.google.snippet.bluetooth;

import android.content.Context;
import android.content.Intent;
import android.widget.EditText;
import androidx.test.core.app.ApplicationProvider;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.uiautomator.By;
import androidx.test.uiautomator.UiDevice;
import androidx.test.uiautomator.UiObject2;
import com.google.android.mobly.snippet.Snippet;
import com.google.android.mobly.snippet.rpc.Rpc;

public class UtilitySnippet implements Snippet {

  private final Context mContext;

  public UtilitySnippet() {
    mContext = ApplicationProvider.getApplicationContext();
  }

  @Rpc(description = "Bring the snippet service to the foreground by starting an activity.")
  public void utilityStartAnActivityWithInputBox() {
    Intent intent = new Intent(mContext, MainActivity.class);
    intent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    mContext.startActivity(intent);
  }

  @Rpc(description = "Get the text from the input box.")
  public String utilityGetInputBoxText() {
    UiDevice device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation());
    device.waitForIdle();
    UiObject2 inputBox = device.findObject(By.clazz(EditText.class));
    if (inputBox != null) {
      return inputBox.getText();
    }
    return "";
  }

  @Override
  public void shutdown() {}
}
