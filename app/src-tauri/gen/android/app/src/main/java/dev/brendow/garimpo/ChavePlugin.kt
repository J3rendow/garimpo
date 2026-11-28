package dev.brendow.garimpo

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

@InvokeArg
class ArgsAssinar {
    lateinit var mensagem: String
}

@InvokeArg
class ArgsAbrir {
    lateinit var url: String
    var tipo: String? = null
}

/**
 * Identidade do aparelho no cofre de chaves do Android.
 *
 * A chave P-256 nasce dentro do hardware (StrongBox quando existe, senão o
 * ambiente seguro do processador) e não pode ser exportada: nem este app
 * consegue ler a chave privada, só pedir que o cofre assine.
 */
@TauriPlugin
class ChavePlugin(private val activity: Activity) : Plugin(activity) {
    private val apelido = "garimpo-aparelho"

    private fun cofre(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun especificacao(strongBox: Boolean): KeyGenParameterSpec {
        val b = KeyGenParameterSpec.Builder(apelido, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
        if (strongBox && Build.VERSION.SDK_INT >= 28) {
            b.setIsStrongBoxBacked(true)
        }
        return b.build()
    }

    private fun gerar() {
        val gerador = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        try {
            gerador.initialize(especificacao(true))
            gerador.generateKeyPair()
        } catch (e: Exception) {
            // Sem StrongBox: fica no ambiente seguro do processador (TEE).
            gerador.initialize(especificacao(false))
            gerador.generateKeyPair()
        }
    }

    private fun tipo(chave: PrivateKey): String {
        return try {
            val info = KeyFactory.getInstance(chave.algorithm, "AndroidKeyStore").getKeySpec(chave, KeyInfo::class.java)
            if (Build.VERSION.SDK_INT >= 31) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "hardware"
                    else -> "software"
                }
            } else {
                @Suppress("DEPRECATION")
                if (info.isInsideSecureHardware) "hardware" else "software"
            }
        } catch (e: Exception) {
            "software"
        }
    }

    @Command
    fun chavePublica(invoke: Invoke) {
        try {
            val c = cofre()
            if (!c.containsAlias(apelido)) gerar()
            val publica = c.getCertificate(apelido).publicKey.encoded
            val privada = c.getKey(apelido, null) as PrivateKey
            val r = JSObject()
            r.put("chave", Base64.encodeToString(publica, Base64.NO_WRAP))
            r.put("tipo", tipo(privada))
            invoke.resolve(r)
        } catch (e: Exception) {
            invoke.reject("não consegui criar a chave do aparelho: ${e.message}")
        }
    }

    @Command
    fun assinar(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(ArgsAssinar::class.java)
            val dados = Base64.decode(args.mensagem, Base64.NO_WRAP)
            val privada = cofre().getKey(apelido, null) as? PrivateKey
                ?: throw IllegalStateException("aparelho sem chave; pareie de novo")
            val s = Signature.getInstance("SHA256withECDSA")
            s.initSign(privada)
            s.update(dados)
            val r = JSObject()
            r.put("assinatura", Base64.encodeToString(s.sign(), Base64.NO_WRAP))
            invoke.resolve(r)
        } catch (e: Exception) {
            invoke.reject("não consegui assinar: ${e.message}")
        }
    }

    /**
     * Entrega um arquivo da pasta final ao app do celular que souber abrir
     * (VLC, galeria...). Só aceita a ponte local do próprio app.
     */
    @Command
    fun abrir(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(ArgsAbrir::class.java)
            val uri = Uri.parse(args.url)
            if (uri.scheme != "http" || uri.host != "127.0.0.1") throw IllegalArgumentException("endereço recusado")
            val i = Intent(Intent.ACTION_VIEW)
            val tipo = args.tipo
            if (tipo.isNullOrEmpty()) i.data = uri else i.setDataAndType(uri, tipo)
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            activity.startActivity(i)
            invoke.resolve()
        } catch (e: ActivityNotFoundException) {
            invoke.reject("nenhum app do celular abre este tipo de arquivo. Para vídeo, instale o VLC.")
        } catch (e: Exception) {
            invoke.reject("não consegui abrir: ${e.message}")
        }
    }

    @Command
    fun apagar(invoke: Invoke) {
        try {
            val c = cofre()
            if (c.containsAlias(apelido)) c.deleteEntry(apelido)
            invoke.resolve()
        } catch (e: Exception) {
            invoke.reject("não consegui apagar a chave: ${e.message}")
        }
    }
}
