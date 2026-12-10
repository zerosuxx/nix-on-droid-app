package com.termux.nix;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;

import java.lang.ref.WeakReference;

/** Presents Android's system VPN consent prompt for a START request. */
public final class PeerimeterVpnConsentActivity extends Activity {
    private static final int VPN_CONSENT_REQUEST = 7314;
    static final String EXTRA_OPERATION_TOKEN = "peerimeter_operation_token";
    private static final String STATE_CONSENT_PROMPT_IN_FLIGHT = "consent_prompt_in_flight";
    private static WeakReference<PeerimeterVpnConsentActivity> visibleActivity = new WeakReference<>(null);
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
        synchronized (PeerimeterVpnConsentActivity.class) {
            visibleActivity = new WeakReference<>(this);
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
        if (requestCode == VPN_CONSENT_REQUEST) {
            consentPromptInFlight = false;
            finishConsent(resultCode == RESULT_OK, operationToken);
        }
    }

    static void cancelOperation(String token) {
        PeerimeterVpnConsentActivity activity;
        synchronized (PeerimeterVpnConsentActivity.class) {
            activity = visibleActivity.get();
        }
        if (activity != null) activity.runOnUiThread(() -> activity.dismissIfMatching(token));
    }

    static boolean matchesOperation(String activeToken, String requestedToken) {
        return activeToken != null && activeToken.equals(requestedToken);
    }

    private void dismissIfMatching(String token) {
        if (!matchesOperation(operationToken, token)) return;
        if (consentPromptInFlight) {
            consentPromptInFlight = false;
            try {
                finishActivity(VPN_CONSENT_REQUEST);
            } catch (RuntimeException ignored) {
                // The system dialog may already have returned its result.
            }
        }
        finish();
    }

    @Override
    protected void onDestroy() {
        synchronized (PeerimeterVpnConsentActivity.class) {
            if (visibleActivity.get() == this) visibleActivity = new WeakReference<>(null);
        }
        super.onDestroy();
    }

    private void finishConsent(boolean approved, String token) {
        new Thread(() -> {
            PeerimeterVpnController.completeConsent(getApplicationContext(), token, approved);
            runOnUiThread(this::finish);
        }, "peerimeter-vpn-consent").start();
    }
}
