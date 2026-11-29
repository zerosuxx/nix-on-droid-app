package com.termux.nix;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;

/** Presents Android's system VPN consent prompt for a START request. */
public final class PeerimeterVpnConsentActivity extends Activity {
    private static final int VPN_CONSENT_REQUEST = 7314;
    static final String EXTRA_OPERATION_TOKEN = "peerimeter_operation_token";
    private static final String STATE_CONSENT_PROMPT_IN_FLIGHT = "consent_prompt_in_flight";
    private String operationToken;
    private boolean consentPromptInFlight;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        operationToken = getIntent().getStringExtra(EXTRA_OPERATION_TOKEN);
        if (operationToken == null) {
            finish();
            return;
        }
        Intent consent = VpnService.prepare(this);
        if (consent == null) {
            finishConsent(true, operationToken);
        } else if (state == null || !state.getBoolean(STATE_CONSENT_PROMPT_IN_FLIGHT, false)) {
            consentPromptInFlight = true;
            startActivityForResult(consent, VPN_CONSENT_REQUEST);
        } else {
            consentPromptInFlight = true;
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        outState.putBoolean(STATE_CONSENT_PROMPT_IN_FLIGHT, consentPromptInFlight);
        super.onSaveInstanceState(outState);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == VPN_CONSENT_REQUEST) finishConsent(resultCode == RESULT_OK, operationToken);
    }

    private void finishConsent(boolean approved, String token) {
        new Thread(() -> {
            PeerimeterVpnController.completeConsent(getApplicationContext(), token, approved);
            runOnUiThread(this::finish);
        }, "peerimeter-vpn-consent").start();
    }
}
