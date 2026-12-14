package eu.faircode.netguard;

/*
    This file is part of NetMoat (Google Play build only).

    NetMoat is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    NetMoat modifications Copyright 2026 by NetMoat contributors
*/

import android.app.Activity;
import android.util.Log;
import android.widget.Toast;

import androidx.annotation.NonNull;

import com.android.billingclient.api.AcknowledgePurchaseParams;
import com.android.billingclient.api.BillingClient;
import com.android.billingclient.api.BillingClientStateListener;
import com.android.billingclient.api.BillingFlowParams;
import com.android.billingclient.api.BillingResult;
import com.android.billingclient.api.PendingPurchasesParams;
import com.android.billingclient.api.ProductDetails;
import com.android.billingclient.api.Purchase;
import com.android.billingclient.api.PurchasesUpdatedListener;
import com.android.billingclient.api.QueryProductDetailsParams;
import com.android.billingclient.api.QueryPurchasesParams;

import java.util.ArrayList;
import java.util.List;

/**
 * Google Play Billing (play build only; never linked into the libre build).
 *
 * One-time products (created in Play Console):
 *   netmoat_lite   -> Lite
 *   netmoat_budget -> Budget
 *   netmoat_pro    -> Pro
 *
 * On a PURCHASED state the tier is granted locally via License.grantTier()
 * and the purchase is acknowledged. Restore re-queries owned purchases.
 * ActivityPlans reaches this class reflectively so the libre build has no
 * billing dependency at all.
 */
public class BillingManager implements PurchasesUpdatedListener {
    private static final String TAG = "NetMoat.Billing";

    private final Activity activity;
    private BillingClient client;

    private BillingManager(Activity activity) {
        this.activity = activity;
    }

    public static boolean startPurchase(Activity activity, String tierName) {
        try {
            BillingManager manager = new BillingManager(activity);
            manager.connect(tierName);
            return true;
        } catch (Throwable ex) {
            Log.w(TAG, "startPurchase " + ex);
            return false;
        }
    }

    public static boolean restore(Activity activity) {
        try {
            BillingManager manager = new BillingManager(activity);
            manager.connect(null);
            return true;
        } catch (Throwable ex) {
            Log.w(TAG, "restore " + ex);
            return false;
        }
    }

    private void connect(final String tierName) {
        client = BillingClient.newBuilder(activity)
                .setListener(this)
                .enablePendingPurchases(PendingPurchasesParams.newBuilder()
                        .enableOneTimeProducts()
                        .build())
                .build();
        client.startConnection(new BillingClientStateListener() {
            @Override
            public void onBillingSetupFinished(@NonNull BillingResult result) {
                if (result.getResponseCode() != BillingClient.BillingResponseCode.OK) {
                    toast("Billing unavailable (" + result.getResponseCode() + ")");
                    return;
                }
                if (tierName == null)
                    queryOwned();
                else
                    queryProduct(tierName);
            }

            @Override
            public void onBillingServiceDisconnected() {
                Log.i(TAG, "Billing disconnected");
            }
        });
    }

    private void queryProduct(String tierName) {
        String productId = skuFor(tierName);
        if (productId == null)
            return;
        QueryProductDetailsParams.Product product = QueryProductDetailsParams.Product.newBuilder()
                .setProductId(productId)
                .setProductType(BillingClient.ProductType.INAPP)
                .build();
        List<QueryProductDetailsParams.Product> products = new ArrayList<>();
        products.add(product);
        client.queryProductDetailsAsync(
                QueryProductDetailsParams.newBuilder().setProductList(products).build(),
                (result, list) -> {
                    if (result.getResponseCode() != BillingClient.BillingResponseCode.OK ||
                            list == null || list.isEmpty()) {
                        toast("Plan not available yet");
                        return;
                    }
                    ProductDetails details = list.get(0);
                    BillingFlowParams params = BillingFlowParams.newBuilder()
                            .setProductDetailsParamsList(java.util.Collections.singletonList(
                                    BillingFlowParams.ProductDetailsParams.newBuilder()
                                            .setProductDetails(details)
                                            .build()))
                            .build();
                    BillingResult flow = client.launchBillingFlow(activity, params);
                    if (flow.getResponseCode() != BillingClient.BillingResponseCode.OK)
                        toast("Purchase failed to start");
                });
    }

    private void queryOwned() {
        client.queryPurchasesAsync(
                QueryPurchasesParams.newBuilder()
                        .setProductType(BillingClient.ProductType.INAPP)
                        .build(),
                (result, purchases) -> {
                    if (result.getResponseCode() != BillingClient.BillingResponseCode.OK)
                        return;
                    License.Tier best = License.Tier.FREE;
                    if (purchases != null)
                        for (Purchase purchase : purchases)
                            if (purchase.getPurchaseState() == Purchase.PurchaseState.PURCHASED)
                                for (String sku : purchase.getProducts()) {
                                    License.Tier tier = tierFor(sku);
                                    if (tier.rank > best.rank)
                                        best = tier;
                                }
                    if (best != License.Tier.FREE) {
                        License.grantTier(activity, best);
                        toast(activity.getString(R.string.plans_key_active, best.name()));
                    } else
                        toast(activity.getString(R.string.plans_key_invalid));
                    endConnection();
                });
    }

    @Override
    public void onPurchasesUpdated(@NonNull BillingResult result,
                                   @NonNull List<Purchase> purchases) {
        if (result.getResponseCode() != BillingClient.BillingResponseCode.OK) {
            if (result.getResponseCode() != BillingClient.BillingResponseCode.USER_CANCELED)
                toast("Purchase failed (" + result.getResponseCode() + ")");
            endConnection();
            return;
        }
        License.Tier best = License.getTier(activity);
        for (Purchase purchase : purchases) {
            if (purchase.getPurchaseState() != Purchase.PurchaseState.PURCHASED)
                continue;
            for (String sku : purchase.getProducts()) {
                License.Tier tier = tierFor(sku);
                if (tier.rank > best.rank)
                    best = tier;
            }
            if (!purchase.isAcknowledged() && purchase.getPurchaseToken() != null) {
                AcknowledgePurchaseParams params = AcknowledgePurchaseParams.newBuilder()
                        .setPurchaseToken(purchase.getPurchaseToken())
                        .build();
                client.acknowledgePurchase(params, (ackResult) ->
                        Log.i(TAG, "acknowledge=" + ackResult.getResponseCode()));
            }
        }
        if (best != License.Tier.FREE) {
            License.grantTier(activity, best);
            toast(activity.getString(R.string.plans_key_active, best.name()));
        }
        endConnection();
    }

    private void endConnection() {
        try {
            if (client != null)
                client.endConnection();
        } catch (Throwable ignored) {
        }
    }

    private void toast(String text) {
        Toast.makeText(activity, text, Toast.LENGTH_LONG).show();
    }

    private static String skuFor(String tierName) {
        if ("LITE".equalsIgnoreCase(tierName))
            return "netmoat_lite";
        if ("BUDGET".equalsIgnoreCase(tierName))
            return "netmoat_budget";
        if ("PRO".equalsIgnoreCase(tierName))
            return "netmoat_pro";
        return null;
    }

    private static License.Tier tierFor(String sku) {
        if ("netmoat_lite".equals(sku))
            return License.Tier.LITE;
        if ("netmoat_budget".equals(sku))
            return License.Tier.BUDGET;
        if ("netmoat_pro".equals(sku))
            return License.Tier.PRO;
        return License.Tier.FREE;
    }
}
