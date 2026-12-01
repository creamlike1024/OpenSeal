package org.openseal.apitest;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.IntentSender;
import android.os.Bundle;
import android.util.Base64;
import android.util.Log;

import org.openintents.openpgp.IOpenPgpService2;
import org.openintents.openpgp.OpenPgpDecryptionResult;
import org.openintents.openpgp.OpenPgpError;
import org.openintents.openpgp.OpenPgpMetadata;
import org.openintents.openpgp.OpenPgpSignatureResult;
import org.openintents.openpgp.util.OpenPgpApi;
import org.openintents.openpgp.util.OpenPgpServiceConnection;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.Arrays;

/**
 * Runs one OpenPGP API call from its extras: action (encrypt, sign_encrypt,
 * sign, detached_sign, decrypt, get_sign_key_id, get_key_ids, get_key,
 * autocrypt, check), input (text) or input_b64, uids (string array),
 * key_ids / sign_key_id (hex), armor (bool), detached_b64, sender. User
 * interaction is shown and the call made again, as mail clients do.
 */
public class Main extends Activity {
    static final String TAG = "ApiTest";
    private OpenPgpServiceConnection conn;
    private Intent pending;
    private byte[] input;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        Intent in = getIntent();
        String action = in.getStringExtra("action");
        Intent data = new Intent();
        switch (action == null ? "" : action) {
            case "encrypt": data.setAction(OpenPgpApi.ACTION_ENCRYPT); break;
            case "sign_encrypt": data.setAction(OpenPgpApi.ACTION_SIGN_AND_ENCRYPT); break;
            case "sign": data.setAction(OpenPgpApi.ACTION_CLEARTEXT_SIGN); break;
            case "detached_sign": data.setAction(OpenPgpApi.ACTION_DETACHED_SIGN); break;
            case "decrypt": data.setAction(OpenPgpApi.ACTION_DECRYPT_VERIFY); break;
            case "get_sign_key_id": data.setAction(OpenPgpApi.ACTION_GET_SIGN_KEY_ID); break;
            case "get_key_ids": data.setAction(OpenPgpApi.ACTION_GET_KEY_IDS); break;
            case "get_key": data.setAction(OpenPgpApi.ACTION_GET_KEY); break;
            case "autocrypt": data.setAction(OpenPgpApi.ACTION_QUERY_AUTOCRYPT_STATUS); break;
            default: data.setAction(OpenPgpApi.ACTION_CHECK_PERMISSION);
        }
        if (in.hasExtra("uids")) data.putExtra(OpenPgpApi.EXTRA_USER_IDS, in.getStringArrayExtra("uids"));
        if (in.hasExtra("key_ids")) {
            String[] h = in.getStringExtra("key_ids").split(",");
            long[] ids = new long[h.length];
            for (int i = 0; i < h.length; i++) ids[i] = Long.parseUnsignedLong(h[i], 16);
            data.putExtra(OpenPgpApi.EXTRA_KEY_IDS, ids);
            data.putExtra(OpenPgpApi.EXTRA_KEY_ID, ids[0]);
        }
        if (in.hasExtra("sign_key_id")) data.putExtra(OpenPgpApi.EXTRA_SIGN_KEY_ID, Long.parseUnsignedLong(in.getStringExtra("sign_key_id"), 16));
        data.putExtra(OpenPgpApi.EXTRA_REQUEST_ASCII_ARMOR, in.getBooleanExtra("armor", true));
        if (in.hasExtra("detached_b64")) data.putExtra(OpenPgpApi.EXTRA_DETACHED_SIGNATURE, Base64.decode(in.getStringExtra("detached_b64"), Base64.DEFAULT));
        if (in.hasExtra("opportunistic")) data.putExtra(OpenPgpApi.EXTRA_OPPORTUNISTIC_ENCRYPTION, in.getBooleanExtra("opportunistic", false));
        if (in.hasExtra("sender")) data.putExtra(OpenPgpApi.EXTRA_SENDER_ADDRESS, in.getStringExtra("sender"));
        if (in.hasExtra("input_b64")) input = Base64.decode(in.getStringExtra("input_b64"), Base64.DEFAULT);
        else if (in.hasExtra("input")) input = in.getStringExtra("input").getBytes();
        pending = data;
        conn = new OpenPgpServiceConnection(this, "org.openseal.app", new OpenPgpServiceConnection.OnBound() {
            @Override public void onBound(IOpenPgpService2 service) { run(); }
            @Override public void onError(Exception e) { Log.e(TAG, "RESULT bind error " + e); finish(); }
        });
        conn.bindToService();
    }

    private void run() {
        final Intent data = pending;
        new Thread(() -> {
            ByteArrayOutputStream os = new ByteArrayOutputStream();
            Intent r = new OpenPgpApi(this, conn.getService()).executeApi(data, input == null ? null : new ByteArrayInputStream(input), os);
            runOnUiThread(() -> handle(r, os.toByteArray()));
        }).start();
    }

    private void handle(Intent r, byte[] out) {
        int code = r.getIntExtra(OpenPgpApi.RESULT_CODE, -1);
        if (code == OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED) {
            PendingIntent pi = r.getParcelableExtra(OpenPgpApi.RESULT_INTENT);
            Log.i(TAG, "INTERACTION");
            try {
                startIntentSenderForResult(pi.getIntentSender(), 1, null, 0, 0, 0);
            } catch (IntentSender.SendIntentException e) {
                Log.e(TAG, "RESULT send error " + e);
                finish();
            }
            return;
        }
        StringBuilder s = new StringBuilder("RESULT code=" + code);
        OpenPgpError err = r.getParcelableExtra(OpenPgpApi.RESULT_ERROR);
        if (err != null) s.append(" error=").append(err.getErrorId()).append(":").append(err.getMessage());
        OpenPgpSignatureResult sig = r.getParcelableExtra(OpenPgpApi.RESULT_SIGNATURE);
        if (sig != null) s.append(" sig=").append(sig.getResult()).append(" signer=").append(sig.getPrimaryUserId())
                .append(" keyid=").append(Long.toHexString(sig.getKeyId())).append(" sender=").append(sig.getSenderStatusResult());
        OpenPgpDecryptionResult dec = r.getParcelableExtra(OpenPgpApi.RESULT_DECRYPTION);
        if (dec != null) s.append(" dec=").append(dec.getResult());
        OpenPgpMetadata md = r.getParcelableExtra(OpenPgpApi.RESULT_METADATA);
        if (md != null) s.append(" filename=").append(md.getFilename());
        if (r.hasExtra(OpenPgpApi.RESULT_SIGN_KEY_ID)) s.append(" sign_key_id=").append(Long.toHexString(r.getLongExtra(OpenPgpApi.RESULT_SIGN_KEY_ID, 0)));
        if (r.hasExtra(OpenPgpApi.RESULT_KEY_IDS)) {
            long[] ids = r.getLongArrayExtra(OpenPgpApi.RESULT_KEY_IDS);
            s.append(" key_ids=");
            for (long id : ids) s.append(Long.toHexString(id)).append(",");
        }
        if (r.hasExtra(OpenPgpApi.RESULT_AUTOCRYPT_STATUS)) s.append(" autocrypt=").append(r.getIntExtra(OpenPgpApi.RESULT_AUTOCRYPT_STATUS, -1));
        if (r.hasExtra(OpenPgpApi.RESULT_SIGNATURE_MICALG)) s.append(" micalg=").append(r.getStringExtra(OpenPgpApi.RESULT_SIGNATURE_MICALG));
        byte[] det = r.getByteArrayExtra(OpenPgpApi.RESULT_DETACHED_SIGNATURE);
        if (det != null) s.append(" detached_b64=").append(Base64.encodeToString(det, Base64.NO_WRAP));
        s.append(" out_b64=").append(Base64.encodeToString(out, Base64.NO_WRAP));
        Log.i(TAG, s.toString());
        finish();
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        if (res == RESULT_OK && data != null) {
            Log.i(TAG, "RETRY");
            pending = data;
            run();
        } else {
            Log.i(TAG, "RESULT cancelled");
            finish();
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (conn != null) conn.unbindFromService();
    }
}
