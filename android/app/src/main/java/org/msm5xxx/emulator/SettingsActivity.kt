package org.msm5xxx.emulator

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withContext
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.clickable
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import kotlinx.coroutines.launch
import androidx.compose.ui.unit.dp
import java.util.Locale
import kotlin.math.roundToInt

/** App-wide options and folders used by the firmware library. */
class SettingsActivity : ComponentActivity() {
    override fun attachBaseContext(base: Context) {
        val language = base.getSharedPreferences(PREFS, MODE_PRIVATE).getString("ui_language", "auto")
        if (language != null && language != "auto") {
            val configuration = android.content.res.Configuration(base.resources.configuration)
            configuration.setLocale(Locale.forLanguageTag(language))
            super.attachBaseContext(base.createConfigurationContext(configuration))
        } else {
            super.attachBaseContext(base)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent { AppTheme { SettingsScreen() } }
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun SettingsScreen() {
        val preferences = getSharedPreferences(PREFS, MODE_PRIVATE)
        var refresh by remember { mutableStateOf(0) }
        var showIcon by rememberSaveable { mutableStateOf(false) }
        var showTime by rememberSaveable { mutableStateOf(false) }
        var storedTimeText by rememberSaveable { mutableStateOf(preferences.getString("network_start_time", "").orEmpty()) }
        var language by rememberSaveable { mutableStateOf(preferences.getString("ui_language", "auto") ?: "auto") }
        var virtualNetwork by remember { mutableStateOf(preferences.getBoolean("virtual_network", false)) }
        var showUim by rememberSaveable { mutableStateOf(false) }
        val cardFields = mapOf(
            "uim_mdn" to R.string.uim_mdn, "uim_imsi" to R.string.uim_imsi,
            "uim_min" to R.string.uim_min, "uim_sid" to R.string.uim_sid,
            "uim_nid" to R.string.uim_nid, "uim_pin" to R.string.uim_pin,
            "uim_phonebook" to R.string.uim_phonebook, "uim_sms" to R.string.uim_sms
        )
        fun cardValues() = cardFields.keys.associateWith { key ->
            when (key) {
                "uim_sid", "uim_nid" -> preferences.getInt(key, 0).toString()
                "uim_mdn", "uim_min" -> preferences.getString(key, "0000000000").orEmpty()
                "uim_imsi" -> preferences.getString(key, "000000000000000").orEmpty()
                else -> preferences.getString(key, "").orEmpty()
            }
        }
        var uimDraft by remember { mutableStateOf(cardValues()) }
        var batteryLevel by rememberSaveable { mutableStateOf(preferences.getInt("battery_level", -1)) }
        var batteryDraft by rememberSaveable { mutableStateOf(batteryLevel) }
        var showBattery by rememberSaveable { mutableStateOf(false) }
        var batterySaving by remember { mutableStateOf(false) }

        val snackbar = remember { SnackbarHostState() }
        val scope = rememberCoroutineScope()
        val iconError = stringResource(R.string.app_icon_error)
        var importingMa7 by remember { mutableStateOf(false) }
        var ma7Enabled by remember { mutableStateOf(preferences.getBoolean("ma7_enabled", false)) }
        DisposableEffect(preferences) {
            val listener = android.content.SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
                if (key == "ma7_enabled") ma7Enabled = preferences.getBoolean("ma7_enabled", false)
            }
            preferences.registerOnSharedPreferenceChangeListener(listener)
            ma7Enabled = preferences.getBoolean("ma7_enabled", false)
            onDispose { preferences.unregisterOnSharedPreferenceChangeListener(listener) }
        }
        val importContext = applicationContext
        val ma7Imported = stringResource(R.string.ma7_imported)
        val ma7Picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) scope.launch {
                importingMa7 = true
                try {
                    withContext(Dispatchers.IO) { Ma7Library.importFile(importContext, uri) }
                    ma7Enabled = true
                    snackbar.showSnackbar(ma7Imported)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (error: Exception) {
                    snackbar.showSnackbar(error.message ?: getString(R.string.ma7_import_failed))
                } finally { importingMa7 = false }
            }
        }
        val romImported = stringResource(R.string.ma7_rom_imported)
        val romPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) scope.launch {
                importingMa7 = true
                try {
                    withContext(Dispatchers.IO) { Ma7Library.importVoiceRom(importContext, uri) }
                    snackbar.showSnackbar(romImported)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (error: Exception) {
                    snackbar.showSnackbar(error.message ?: getString(R.string.ma7_import_failed))
                } finally { importingMa7 = false }
            }
        }
        Scaffold(topBar = {
            TopAppBar(title = { Text(stringResource(R.string.settings_title)) }, navigationIcon = {
                IconButton(onClick = { finish() }) {
                    Icon(painterResource(R.drawable.ic_arrow_back), stringResource(R.string.back))
                }
            })
        }, snackbarHost = { SnackbarHost(snackbar) }) { insets ->
            Column(
                modifier = Modifier.fillMaxSize().padding(insets).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(0.dp)
            ) {
                SectionTitle(R.string.library_folders)
                val folders = remember(refresh) { FirmwareLibraryScreen.folders(this@SettingsActivity).toList() }
                if (folders.isEmpty()) {
                    ListItem(headlineContent = { Text(stringResource(R.string.library_no_folders)) })
                }
                folders.forEach { folder ->
                    ListItem(
                        headlineContent = { Text(folderLabel(folder)) },
                        trailingContent = {
                            TextButton(onClick = {
                                FirmwareLibraryScreen.removeFolder(this@SettingsActivity, folder)
                                refresh++
                            }) { Text(stringResource(R.string.library_remove_folder)) }
                        }
                    )
                }
                ListItem(
                    headlineContent = { Text(stringResource(R.string.library_add_folder)) },
                    modifier = Modifier.clickable { returnAction(ACTION_ADD_FOLDER) }
                )
                ListItem(
                    headlineContent = { Text(stringResource(R.string.library_import)) },
                    modifier = Modifier.clickable { returnAction(ACTION_IMPORT_FILE) }
                )

                SectionTitle(R.string.app_icon)
                val currentIcon = if (AppIconChoice.isSimple(this@SettingsActivity)) R.string.app_icon_simple else R.string.app_icon_full
                ListItem(
                    headlineContent = { Text(stringResource(currentIcon)) },
                    modifier = Modifier.clickable { showIcon = true }
                )

                SectionTitle(R.string.library_session_settings)
                ListItem(
                    headlineContent = { Text(stringResource(R.string.battery_level)) },
                    supportingContent = { Text(if (batteryLevel < 0) stringResource(R.string.battery_default) else "$batteryLevel%") },
                    modifier = Modifier.clickable { batteryDraft = batteryLevel; showBattery = true }
                )
                PreferenceSwitch(preferences, "virtual_network", false, R.string.virtual_network) { virtualNetwork = it }
                PreferenceSwitch(preferences, "uim_card_present", true, R.string.uim_card_present)
                ListItem(headlineContent = { Text(stringResource(R.string.uim_profile)) },
                    supportingContent = { Text(stringResource(R.string.uim_profile_help)) },
                    modifier = Modifier.clickable {
                        uimDraft = cardValues()
                        showUim = true
                    })
                NetworkControls(preferences)
                ListItem(
                    headlineContent = { Text(stringResource(R.string.network_time)) },
                    supportingContent = {
                        val parsed = NetworkTimeValue.parse(storedTimeText)
                        Text(if (parsed == null) stringResource(R.string.time_device_clock)
                        else NetworkTimeValue.display(parsed, resources.configuration.locales[0]))
                    },
                    modifier = Modifier.clickable(enabled = virtualNetwork) { showTime = true }
                )
                PreferenceSwitch(preferences, "persistent_state", true, R.string.persistent_state)
                PreferenceSwitch(preferences, "experimental_rex", false, R.string.experimental_rex)
                PreferenceSwitch(preferences, "keep_running_background", false, R.string.keep_running_background)

                SectionTitle(R.string.ma7_title)
                ListItem(
                    headlineContent = { Text(stringResource(R.string.ma7_enabled)) },
                    supportingContent = { Text(stringResource(R.string.ma7_description)) },
                    trailingContent = { Switch(checked = ma7Enabled, onCheckedChange = null) },
                    modifier = Modifier.toggleable(value = ma7Enabled, role = Role.Switch) {
                        ma7Enabled = it
                        preferences.edit().putBoolean("ma7_enabled", it).apply()
                    }
                )
                ListItem(
                    headlineContent = { Text(stringResource(if (importingMa7) R.string.ma7_importing else R.string.ma7_import)) },
                    modifier = Modifier.clickable(enabled = !importingMa7) { ma7Picker.launch(arrayOf("*/*")) }
                )
                ListItem(
                    headlineContent = { Text(stringResource(R.string.ma7_rom_import)) },
                    supportingContent = { Text(stringResource(R.string.ma7_rom_description)) },
                    modifier = Modifier.clickable(enabled = !importingMa7) { romPicker.launch(arrayOf("*/*")) }
                )
                UpdatesUi(this@SettingsActivity, settings = true)

                SectionTitle(R.string.ui_language)
                LanguageChoice(language) { selected ->
                    language = selected
                    preferences.edit().putString("ui_language", selected).apply()
                    recreate()
                }
                HorizontalDivider()
            }
        }
        if (showUim) AlertDialog(onDismissRequest = { showUim = false },
            title = { Text(stringResource(R.string.uim_profile)) },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) {
                cardFields.forEach { (key, label) ->
                    OutlinedTextField(
                        value = uimDraft[key].orEmpty(),
                        onValueChange = { uimDraft = uimDraft + (key to it) },
                        label = { Text(stringResource(label)) },
                        singleLine = key != "uim_phonebook" && key != "uim_sms",
                        visualTransformation = if (key == "uim_pin")
                            androidx.compose.ui.text.input.PasswordVisualTransformation()
                        else androidx.compose.ui.text.input.VisualTransformation.None
                    )
                }
                if (!validUimDraft(uimDraft)) Text(stringResource(R.string.uim_invalid), color = MaterialTheme.colorScheme.error)
            } }, confirmButton = { TextButton(onClick = {
                val editor = preferences.edit()
                uimDraft.forEach { (key, value) -> if (key == "uim_sid" || key == "uim_nid") editor.putInt(key, value.toInt()) else editor.putString(key, value) }
                editor.apply(); showUim = false
            }, enabled = validUimDraft(uimDraft)) { Text(stringResource(R.string.save)) } }, dismissButton = { TextButton(onClick = { showUim = false }) { Text(stringResource(R.string.cancel)) } })

        if (showBattery) {
            val title = stringResource(R.string.battery_level)
            AlertDialog(
                onDismissRequest = { if (!batterySaving) showBattery = false },
                title = { Text(title) },
                text = {
                    Column {
                        ListItem(
                            headlineContent = { Text(stringResource(R.string.battery_default)) },
                            trailingContent = { Switch(checked = batteryDraft < 0, onCheckedChange = null) },
                            modifier = Modifier.toggleable(value = batteryDraft < 0, enabled = !batterySaving,
                                role = Role.Switch, onValueChange = { batteryDraft = if (it) -1 else 100 })
                        )
                        if (batteryDraft >= 0) {
                            Text("$batteryDraft%")
                            Slider(value = batteryDraft.toFloat(), onValueChange = { batteryDraft = it.roundToInt() },
                                valueRange = 0f..100f, steps = 99, enabled = !batterySaving,
                                modifier = Modifier.semantics { contentDescription = title })
                        }
                        Text(stringResource(R.string.battery_live))
                    }
                },
                confirmButton = { TextButton(enabled = !batterySaving, onClick = {
                    val requested = batteryDraft
                    batterySaving = true
                    scope.launch {
                        try {
                            withContext(Dispatchers.IO) { PythonRuntime.setBatteryLevel(requested) }
                            preferences.edit().putInt("battery_level", requested).apply()
                            batteryLevel = requested; showBattery = false
                        } catch (cancelled: CancellationException) { throw cancelled }
                        catch (error: Exception) { snackbar.showSnackbar(error.message ?: getString(R.string.error_input_failed)) }
                        finally { batterySaving = false }
                    }
                }) { Text(stringResource(R.string.save)) } },
                dismissButton = { TextButton(enabled = !batterySaving, onClick = { showBattery = false }) { Text(stringResource(R.string.cancel)) } }
            )
        }
        if (showIcon) {
            val initial = AppIconChoice.isSimple(this)
            IconChoiceDialog(initial, onDismiss = { showIcon = false }, onChoose = { simple ->
                if (!AppIconChoice.setSimple(this, simple)) scope.launch { snackbar.showSnackbar(iconError) }
                showIcon = false
            })
        }
        if (showTime) {
            NetworkTimeDialog(initial = storedTimeText, onDismiss = { showTime = false }) { stored ->
                preferences.edit().putBoolean("network_host_time", stored.isEmpty()).putString("network_start_time", stored).apply()
                storedTimeText = stored
                showTime = false
            }
        }
    }

    private fun returnAction(action: String) {
        setResult(RESULT_OK, Intent().putExtra(EXTRA_ACTION, action))
        finish()
    }



    private fun folderLabel(folder: String): String {
        val segment = Uri.parse(folder).lastPathSegment ?: folder
        val path = Uri.decode(segment)
        return if (path.contains(':')) path.substringAfter(':') else path
    }

    companion object {
        const val EXTRA_ACTION = "action"
        const val ACTION_ADD_FOLDER = "folder"
        const val ACTION_IMPORT_FILE = "file"
        private const val PREFS = "launcher"
    }
}

private fun validUimDraft(values: Map<String, String>): Boolean {
    fun digits(key: String, count: Int) = values[key]?.let { it.length == count && it.all { c -> c in '0'..'9' } } == true
    val sid = values["uim_sid"]?.toIntOrNull() ?: return false
    val nid = values["uim_nid"]?.toIntOrNull() ?: return false
    if (!digits("uim_mdn", 10) || !digits("uim_min", 10) || !digits("uim_imsi", 15) || sid !in 0..32767 || nid !in 0..65535) return false
    val pin = values["uim_pin"].orEmpty()
    if (pin.isNotEmpty() && (pin.length !in 4..8 || pin.any { it !in '0'..'9' })) return false
    fun records(key: String): List<String> {
        val value = values[key].orEmpty()
        if (value.isEmpty()) return emptyList()
        val rows = value.split('\n')
        return if (rows.last().isEmpty()) rows.dropLast(1) else rows
    }
    val contacts = records("uim_phonebook")
    val sms = records("uim_sms")
    return contacts.size <= 16 && sms.size <= 16 && contacts.all { line ->
        val parts = line.split('|'); parts.size == 2 && parts[0].length in 1..18 && parts[0].all { it.code in 32..126 } && parts[1].length in 1..20 && parts[1].all { it in '0'..'9' }
    } && sms.all { it.length in 2..510 && it.length % 2 == 0 && it.all { c -> c in '0'..'9' || c.lowercaseChar() in 'a'..'f' } }
}

@Composable
private fun SectionTitle(resource: Int) {
    Text(
        text = stringResource(resource),
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.fillMaxWidth().padding(start = 16.dp, top = 18.dp, end = 16.dp, bottom = 6.dp)
    )
}

@Composable
private fun PreferenceSwitch(preferences: android.content.SharedPreferences, key: String, fallback: Boolean, label: Int, changed: (Boolean) -> Unit = {}) {
    var checked by remember(key) { mutableStateOf(preferences.getBoolean(key, fallback)) }
    ListItem(
        headlineContent = { Text(stringResource(label)) },
        trailingContent = {
            Switch(checked = checked, onCheckedChange = null)
        },
        modifier = Modifier.toggleable(
            value = checked,
            role = Role.Switch,
            onValueChange = {
                checked = it
                preferences.edit().putBoolean(key, it).apply()
                changed(it)
            }
        )
    )
}

@Composable
private fun LanguageChoice(selected: String, onSelected: (String) -> Unit) {
    val choices = listOf(
        "auto" to R.string.language_auto,
        "ko" to R.string.language_korean,
        "en" to R.string.language_english
    )
    choices.forEach { (value, label) ->
        ListItem(
            headlineContent = { Text(stringResource(label)) },
            leadingContent = { RadioButton(selected = selected == value, onClick = null) },
            modifier = Modifier.selectable(
                selected = selected == value,
                role = Role.RadioButton,
                onClick = { onSelected(value) }
            )
        )
    }
}

@Composable
private fun IconChoiceDialog(initial: Boolean, onDismiss: () -> Unit, onChoose: (Boolean) -> Unit) {
    var selected by rememberSaveable(initial) { mutableStateOf(initial) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.app_icon)) },
        text = {
            Column {
                listOf(false to R.string.app_icon_full, true to R.string.app_icon_simple).forEach { (simple, label) ->
                    ListItem(
                        headlineContent = { Text(stringResource(label)) },
                        leadingContent = { RadioButton(selected = selected == simple, onClick = null) },
                        modifier = Modifier.selectable(selected = selected == simple, role = Role.RadioButton, onClick = { selected = simple })
                    )
                }
            }
        },
        confirmButton = { TextButton(onClick = { onChoose(selected) }) { Text(stringResource(R.string.save)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } }
    )
}
