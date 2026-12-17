package dev.latchet.phone

import android.Manifest
import android.app.*
import android.content.*
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.*
import android.graphics.drawable.GradientDrawable
import android.net.*
import android.os.Bundle
import android.text.*
import android.view.*
import android.widget.*
import kotlinx.coroutines.*
import java.io.File

class Main : Activity() {
    private val dark get() = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
    private val ink get() = if (dark) 0xffedf6f4.toInt() else 0xff112e33.toInt()
    private val muted get() = if (dark) 0xffacc4c3.toInt() else 0xff496569.toInt()
    private val accent get() = if (dark) 0xff71e1c4.toInt() else 0xff006c5c.toInt()
    private val base get() = if (dark) 0xff102326.toInt() else 0xfff5f9f8.toInt()
    private val prefs by lazy { getSharedPreferences("network", MODE_PRIVATE) }
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var loginJob: Job? = null
    private lateinit var column: LinearLayout
    private var secondary = false
    private var pending: String? = null
    private var requested: String? = null
    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()

    override fun onCreate(state: Bundle?) {
        setTheme(if (dark) android.R.style.Theme_Material_NoActionBar else android.R.style.Theme_Material_Light_NoActionBar)
        super.onCreate(state)
        window.statusBarColor = base
        window.navigationBarColor = base
        if (!dark) window.decorView.systemUiVisibility =
            View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
        column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(28), dp(42), dp(28), dp(32))
        }
        setContentView(ScrollView(this).apply { setBackgroundColor(base); addView(column) })
        scope.launch {
            Connection.screen.collect { screen ->
                runOnUiThread { if (!secondary && !isDestroyed) render(screen) }
            }
        }
    }

    private fun add(view: View, gap: Int = 16, height: Int = -2) {
        column.addView(view, LinearLayout.LayoutParams(-1, height).apply { topMargin = dp(gap) })
    }

    private fun label(value: String, size: Int = 17, color: Int = muted, gap: Int = 12) {
        add(TextView(this).apply {
            text = value
            textSize = size.toFloat()
            setTextColor(color)
            if (size >= 24) typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
        }, gap)
    }

    private fun button(id: Int, filled: Boolean = false, action: () -> Unit) {
        add(Button(this).apply {
            setText(id)
            isAllCaps = false
            textSize = 17f
            setTextColor(if (filled) base else accent)
            background = GradientDrawable().apply {
                cornerRadius = dp(15).toFloat()
                if (filled) setColor(accent) else setStroke(dp(1), accent)
            }
            stateListAnimator = null
            setOnClickListener { action() }
        }, 14, dp(54))
    }

    private fun page(title: Int) {
        column.removeAllViews()
        add(TextView(this).apply {
            text = "Latchet"
            textSize = 22f
            setTextColor(ink)
            setCompoundDrawablesWithIntrinsicBounds(R.drawable.icon, 0, 0, 0)
            compoundDrawablePadding = dp(10)
            gravity = Gravity.CENTER_VERTICAL
        }, 0)
        label(getString(title), 32, ink, 48)
    }

    private fun render(screen: Screen = Connection.screen.value, error: Int = 0) {
        secondary = false
        loginJob?.cancel()
        loginJob = null
        val name = screen.name.ifEmpty { prefs.getString("name", "").orEmpty() }
        val network = screen.network.ifEmpty { prefs.getString("network", "").orEmpty() }
        val problem = if (error != 0) error else if (screen.phase == Phase.ERROR) R.string.failure else 0
        if (name.isEmpty() && !screen.active && screen.phase != Phase.STOPPING) {
            page(R.string.join)
            label(getString(R.string.intro))
            val key = EditText(this).apply {
                setHint(R.string.key)
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
                isSaveEnabled = false
                filters = arrayOf(InputFilter.LengthFilter(16384))
            }
            add(key, 32)
            button(R.string.join, true) {
                val value = key.text.toString().trim()
                key.text.clear()
                prepare(value)
            }
            button(R.string.scan) {
                if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) scan()
                else requestPermissions(arrayOf(Manifest.permission.CAMERA), 1)
            }
            button(R.string.sign) { sign() }
        } else {
            page(when (screen.phase) {
                Phase.CONNECTED -> R.string.connected
                Phase.CONNECTING -> R.string.connecting
                Phase.STOPPING -> R.string.stopping
                else -> R.string.offline
            })
            label(getString(R.string.scope))
            add(Switch(this).apply {
                setText(R.string.connect)
                textSize = 20f
                isChecked = screen.active
                isEnabled = screen.phase != Phase.STOPPING
                setOnClickListener {
                    if (screen.active) startService(Intent(this@Main, Tunnel::class.java).setAction("stop"))
                    else prepare(null)
                }
            }, 32, dp(56))
            if (name.isNotEmpty()) {
                label(getString(R.string.node), gap = 32)
                label(name, 24, ink, 4)
                label(getString(R.string.network), gap = 24)
                label(network, 24, ink, 4)
                if (!screen.active && screen.phase != Phase.STOPPING) button(R.string.forget) {
                    AlertDialog.Builder(this).setMessage(R.string.forget_hint)
                        .setNegativeButton(R.string.cancel, null)
                        .setPositiveButton(R.string.forget) { _, _ ->
                            if (File(noBackupFilesDir, "node").deleteRecursively()) {
                                prefs.edit().clear().apply()
                                Connection.screen.value = Screen()
                                render()
                            } else {
                                render(error = R.string.forget_failed)
                            }
                        }.show()
                }
            }
        }
        if (problem != 0) label(getString(problem), color = if (dark) 0xffffabaa.toInt() else 0xffa32625.toInt())
    }

    private fun prepare(key: String?, name: String? = null) {
        if (key != null && !(key.startsWith("latchet1.") || key.startsWith("latchet1_"))) {
            render(error = R.string.invalid)
            return
        }
        pending = key
        requested = name
        val prompt = VpnService.prepare(this)
        if (prompt == null) connect() else startActivityForResult(prompt, 2)
    }

    private fun connect() {
        secondary = false
        Connection.screen.value = Connection.screen.value.copy(phase = Phase.CONNECTING)
        Connection.key = pending
        Connection.requestedName = requested
        pending = null
        startForegroundService(Intent(this, Tunnel::class.java))
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (resultCode == RESULT_OK && (pending != null || prefs.contains("name"))) connect()
        else {
            pending = null
            render(error = R.string.denied)
        }
    }

    override fun onRequestPermissionsResult(code: Int, names: Array<String>, results: IntArray) {
        if (results.firstOrNull() == PackageManager.PERMISSION_GRANTED) scan()
        else render(error = R.string.camera)
    }

    private fun scan() {
        secondary = true
        page(R.string.scan)
        label(getString(R.string.aim))
        add(Scanner(this) { value ->
            if (value == null) render(error = R.string.camera)
            else { render(); prepare(value.trim()) }
        }, 16, dp(320))
        button(R.string.cancel) { render() }
    }

    private fun sign() {
        secondary = true
        page(R.string.sign)
        label(getString(R.string.approve))
        button(R.string.browser, true) {
            page(R.string.sign)
            label(getString(R.string.wait))
            button(R.string.cancel) { render() }
            loginJob = scope.launch {
                val current = coroutineContext.job
                try {
                    val grant = login { code ->
                        runOnUiThread {
                            if (loginJob === current && !isDestroyed) {
                                page(R.string.sign)
                                label(code, 30, accent)
                                label(getString(R.string.approve))
                                button(R.string.cancel) { render() }
                                try {
                                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("$HOST/device?code=$code")))
                                } catch (_: ActivityNotFoundException) { render(error = R.string.login_error) }
                            }
                        }
                    }
                    val key = grant.getString("join_key")
                    val name = grant.getString("node_name")
                    runOnUiThread {
                        if (loginJob === current && secondary && !isDestroyed) {
                            page(R.string.sign)
                            label(grant.optString("network"), 24, ink)
                            button(R.string.connect, true) { prepare(key, name) }
                            button(R.string.cancel) { render() }
                        }
                    }
                } catch (_: Exception) {
                    if (isActive) runOnUiThread {
                        if (loginJob === current && !isDestroyed) render(error = R.string.login_error)
                    }
                }
            }
        }
        button(R.string.cancel) { render() }
    }

    override fun onBackPressed() {
        if (secondary) render() else super.onBackPressed()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}
