// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.bridge

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec

/** The enrollment export contains only the public key. Keep it separate from v1 storage. */
object ClientEnrollmentKey {
    private const val provider = "AndroidKeyStore"
    private const val alias = "phaseroot.v2.enrollment.client.p256"

    @Synchronized
    fun exportPublicPem(): String {
        val store = KeyStore.getInstance(provider).apply { load(null) }
        if (!store.containsAlias(alias)) {
            val params = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, provider).apply {
                initialize(params)
            }.generateKeyPair()
        }
        val spki = checkNotNull(store.getCertificate(alias)).publicKey.encoded
        val body = Base64.encodeToString(spki, Base64.NO_WRAP).chunked(64).joinToString("\n")
        return "-----BEGIN PUBLIC KEY-----\n$body\n-----END PUBLIC KEY-----\n"
    }
}
