package org.msm5xxx.emulator

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.focusable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.key.*
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.*
import androidx.compose.ui.unit.dp
import org.json.JSONObject

@Composable
internal fun MatrixScreen(activity: MainActivity, onClose: () -> Unit, setRelease: (() -> Unit) -> Unit) {
    var snapshot by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var edit by remember { mutableStateOf(false) }
    var choice by remember { mutableStateOf<Pair<Int, Int>?>(null) }
    var reset by remember { mutableStateOf(false) }
    var held by remember { mutableStateOf<Pair<Int, Int>?>(null) }
    fun request(value: JSONObject, update: Boolean = true) {
        activity.matrixRequest(value, { if (update) snapshot = it }, { error = it })
    }
    fun release() {
        held?.let { (row, column) ->
            held = null
            activity.matrixRequest(JSONObject().put("op", "contact").put("row", row).put("column", column).put("pressed", false),
                { if (!it.optBoolean("accepted")) error = activity.getString(R.string.matrix_rejected) }, { error = it })
        }
    }
    fun press(row: Int, column: Int) {
        if (held != null) return
        held = row to column
        activity.matrixRequest(JSONObject().put("op", "contact").put("row", row).put("column", column).put("pressed", true),
            { if (!it.optBoolean("accepted")) { held = null; error = activity.getString(R.string.matrix_rejected) } },
            { held = null; error = it })
    }
    SideEffect { setRelease { release() } }
    DisposableEffect(Unit) { onDispose { release() } }
    LaunchedEffect(Unit) { request(JSONObject().put("op", "snapshot")) }
    BackHandler { onClose() }
    Surface(Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().padding(12.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                TextButton(onClick = onClose) { Text(stringResource(R.string.matrix_close)) }
                Text(stringResource(R.string.matrix_title), style = MaterialTheme.typography.titleLarge)
                TextButton(onClick = { release(); activity.releaseForMatrix(); edit = !edit }) {
                    Text(stringResource(if (edit) R.string.matrix_done else R.string.matrix_edit))
                }
            }
            Text(stringResource(if (edit) R.string.matrix_edit_hint else R.string.matrix_press_hint))
            if (edit) TextButton(onClick = { reset = true }, enabled = snapshot?.isNull("matrix") == false) {
                Text(stringResource(R.string.matrix_reset_all))
            }
            val data = snapshot
            if (data != null && data.isNull("matrix")) Text(stringResource(R.string.matrix_unavailable))
            else if (data == null) CircularProgressIndicator()
            else {
                val grid = data.getJSONObject("matrix")
                val roles = data.getJSONArray("roles")
                val bindings = data.getJSONArray("bindings")
                Column(Modifier.verticalScroll(rememberScrollState()).horizontalScroll(rememberScrollState())) {
                    for (row in 0 until grid.getInt("rows")) {
                        Row {
                            for (column in 0 until grid.getInt("columns")) {
                                val codes = grid.getJSONArray("codes").getJSONArray(row)
                                val code = if (codes.isNull(column)) null else codes.getInt(column)
                                val name = when (code) {
                                    in 0x30..0x39 -> code!!.toChar().toString()
                                    0x2a -> "*"; 0x23 -> "#"; 0x50 -> "SEND"; 0x51 -> "END"; 0x52 -> "CLR"
                                    else -> "–"
                                }
                                val routes = (0 until bindings.length()).map { bindings.getJSONObject(it) }
                                    .filter { it.getInt("row") == row && it.getInt("column") == column }
                                    .map { binding ->
                                        val role = (0 until roles.length()).map { roles.getJSONObject(it) }
                                            .firstOrNull { it.getInt("bit") == binding.getInt("bit") }
                                        val source = when (binding.getString("source")) {
                                            "user" -> R.string.matrix_source_user
                                            "key_mapping" -> R.string.matrix_source_mapping
                                            else -> R.string.matrix_source_detected
                                        }
                                        "${role?.optString("accessible_name") ?: binding.getInt("bit")} (${activity.getString(source)})"
                                    }
                                val text = listOf(code?.let { "0x%02X".format(it) } ?: "–", name, *routes.toTypedArray()).joinToString("\n")
                                val description = stringResource(R.string.matrix_cell_description, row, column, text)
                                Surface(Modifier.padding(2.dp).width(130.dp).heightIn(min = 72.dp)
                                    .semantics(mergeDescendants = true) {
                                        contentDescription = description
                                        role = Role.Button
                                        onClick { if (edit) choice = row to column else { press(row, column); release() }; true }
                                    }.onKeyEvent { event ->
                                        if (event.key != Key.Enter && event.key != Key.Spacebar && event.key != Key.NumPadEnter) false
                                        else {
                                            if (event.type == KeyEventType.KeyDown) { if (!edit) press(row, column) }
                                            else if (event.type == KeyEventType.KeyUp) { if (edit) choice = row to column else release() }
                                            true
                                        }
                                    }.focusable().pointerInput(edit, row, column) {
                                        detectTapGestures(onPress = {
                                            if (!edit) press(row, column)
                                            val completed = tryAwaitRelease()
                                            if (edit && completed) choice = row to column else release()
                                        })
                                    }, tonalElevation = 3.dp, shape = MaterialTheme.shapes.small) {
                                    Text(text, Modifier.padding(8.dp), style = MaterialTheme.typography.bodyMedium)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    choice?.let { (row, column) ->
        AlertDialog(onDismissRequest = { choice = null }, title = { Text(stringResource(R.string.matrix_choose, row, column)) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    val roles = snapshot!!.getJSONArray("roles")
                    for (index in 0 until roles.length()) {
                        val role = roles.getJSONObject(index)
                        TextButton(onClick = {
                            request(JSONObject().put("op", "bind").put("row", row).put("column", column).put("bit", role.getInt("bit")))
                            choice = null
                        }) { Text(role.getString("accessible_name")) }
                    }
                }
            }, confirmButton = { TextButton(onClick = {
                request(JSONObject().put("op", "bind").put("row", row).put("column", column).put("bit", JSONObject.NULL)); choice = null
            }) { Text(stringResource(R.string.matrix_reset_cell)) } },
            dismissButton = { TextButton(onClick = { choice = null }) { Text(stringResource(R.string.cancel)) } })
    }
    if (reset) AlertDialog(onDismissRequest = { reset = false }, title = { Text(stringResource(R.string.matrix_reset_all)) },
        text = { Text(stringResource(R.string.matrix_reset_confirm)) }, confirmButton = {
            TextButton(onClick = { request(JSONObject().put("op", "reset")); reset = false }) { Text(stringResource(R.string.matrix_reset_all)) }
        }, dismissButton = { TextButton(onClick = { reset = false }) { Text(stringResource(R.string.cancel)) } })
    error?.let { message -> AlertDialog(onDismissRequest = { error = null }, title = { Text(stringResource(R.string.matrix_title)) },
        text = { Text(message) }, confirmButton = { TextButton(onClick = { error = null }) { Text(stringResource(android.R.string.ok)) } }) }
}
