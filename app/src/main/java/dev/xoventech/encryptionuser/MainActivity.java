 package dev.xoventech.encryptionuser;

import android.os.AsyncTask;
import android.os.Bundle;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import org.json.JSONException;
import org.json.JSONObject;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;

 public class MainActivity extends AppCompatActivity {

     TextView response;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_main);


        String url = "https://xovenbase.blogspot.com/2025/08/italian-lan.html";
        String secretKey = "ali@2";

        response = findViewById(R.id.response);

//        fetchAndDecrypt();

        SecureFetcher.fetchAndDecrypt(this, url, secretKey, new SecureFetcher.Callback() {
            @Override
            public void onSuccess(JSONObject json) {
                // direct JSON access:
                String message = json.optString("adNetwork");
                response.setText(message);
            }

            @Override
            public void onError(SecureFetcher.FetchError error) {

            }
        });












    }



    private void fetchAndDecrypt() {
        String url = "https://xovenbase.blogspot.com/2025/08/italian-lan.html";
        String secretKey = "ali@2";

        if (url.isEmpty() || secretKey.isEmpty()) {
            Toast.makeText(this, "Enter both URL and secret key", Toast.LENGTH_SHORT).show();
            return;
        }

        if (!url.startsWith("http")) {
            Toast.makeText(this, "Enter a valid URL (starting with http/https)", Toast.LENGTH_SHORT).show();
            return;
        }

        new FetchContentTask().execute(url, secretKey);
    }

    private class FetchContentTask extends AsyncTask<String, Void, String> {
        private String secretKey;
        private Exception error;

        @Override
        protected String doInBackground(String... params) {
            try {
                String url = params[0];
                secretKey = params[1];
                Document doc = Jsoup.connect(url).get();
                String content = doc.select("div.post-body.entry-content").first().text();
                if (content.isEmpty()) {
                    throw new Exception("No content found in post-body");
                }
                return CryptoUtils.decrypt(content, secretKey);
            } catch (Exception e) {
                error = e;
                return null;
            }
        }

        @Override
        protected void onPostExecute(String result) {
            if (result != null) {
                response.setText(result);
            } else {
                Toast.makeText(MainActivity.this, "Error: " + error.getMessage(), Toast.LENGTH_LONG).show();
            }
        }
    }
}