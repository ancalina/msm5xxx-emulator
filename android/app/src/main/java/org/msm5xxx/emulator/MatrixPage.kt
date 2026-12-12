package org.msm5xxx.emulator

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.sp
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
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
internal fun MatrixPage(activity: MainActivity, setRelease: (() -> Unit) -> Unit) {
    var snapshot by remember { mutableStateOf<JSONObject?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var edit by remember { mutableStateOf(false) }
    var choice by remember { mutableStateOf<Pair<Int, Int>?>(null) }
    var reset by remember { mutableStateOf(false) }
    var held by remember { mutableStateOf<Pair<Int, Int>?>(null) }
    val scope = rememberCoroutineScope()
    val duration = remember { KeyPressDuration() }
    var generation by remember { mutableIntStateOf(0) }
    fun request(value: JSONObject, update: Boolean = true) {
        activity.matrixRequest(value, { if (update) snapshot = it }, { error = it })
    }
    fun release() {
        held?.let { (row, column) ->
            held = null
            generation++
            activity.matrixRequest(JSONObject().put("op", "contact").put("row", row).put("column", column).put("pressed", false),
                { if (!it.optBoolean("accepted")) error = activity.getString(R.string.matrix_rejected) }, { error = it })
        }
    }
    fun press(row: Int, column: Int) {
        if (held != null) return
        held = row to column
        generation++
        duration.pressed(activity, row * 256 + column, System.nanoTime())
        val pressGeneration = generation
        activity.matrixRequest(JSONObject().put("op", "contact").put("row", row).put("column", column).put("pressed", true),
            { if (!it.optBoolean("accepted")) { if (generation == pressGeneration) { held = null; generation++ }; error = activity.getString(R.string.matrix_rejected) } },
            { if (generation == pressGeneration) { held = null; generation++ }; error = it })
    }
    fun releaseAfterTap() {
        val contact = held ?: return
        val current = generation
        val wait = duration.releaseDelayMillis(activity, contact.first * 256 + contact.second, System.nanoTime())
        scope.launch {
            delay(wait)
            if (generation == current) release()
        }
    }
    SideEffect { setRelease { release() } }
    DisposableEffect(Unit) { onDispose { release() } }
    LaunchedEffect(Unit) { request(JSONObject().put("op", "snapshot")) }
    BoxWithConstraints(Modifier.fillMaxSize().background(Color.Black)) {
    val keyWidth = maxWidth / 3
    Column(Modifier.fillMaxSize()) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                if (edit) TextButton(onClick = { reset = true }, enabled = snapshot?.isNull("matrix") == false, colors = ButtonDefaults.textButtonColors(contentColor = Color.White)) { Text(stringResource(R.string.matrix_reset_all)) }
                TextButton(onClick = { release(); activity.releaseForMatrix(); edit = !edit }, colors = ButtonDefaults.textButtonColors(contentColor = Color.White)) {
                    Text(stringResource(if (edit) R.string.matrix_done else R.string.matrix_edit))
                }
            }

            val data = snapshot
            if (data != null && data.isNull("matrix")) Text(stringResource(R.string.matrix_unavailable), color = Color.White)
            else if (data == null) CircularProgressIndicator()
            else {
                val grid = data.getJSONObject("matrix")
                val roles = data.getJSONArray("roles")
                val bindings = data.getJSONArray("bindings")
                BoxWithConstraints(Modifier.weight(1f).fillMaxWidth()) {
                val keyHeight = (maxHeight / grid.getInt("rows").coerceAtLeast(1)).coerceAtLeast(32.dp)
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).horizontalScroll(rememberScrollState())) {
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
                                        role?.optString("accessible_name") ?: binding.getInt("bit").toString()
                                    }
                                val text = listOf(code?.let { "0x%02X".format(it) } ?: "–", if (routes.isEmpty()) name else routes.joinToString(", ")).joinToString("\n")
                                val description = stringResource(R.string.matrix_cell_description, row, column, text)
                                Surface(Modifier.width(keyWidth).height(keyHeight).border(0.5.dp, Color(0xff121212))
                                    .semantics(mergeDescendants = true) {
                                        contentDescription = description
                                        role = Role.Button
                                        onClick { if (edit) choice = row to column else { press(row, column); releaseAfterTap() }; true }
                                    }.onKeyEvent { event ->
                                        if (event.key != Key.Enter && event.key != Key.Spacebar && event.key != Key.NumPadEnter) false
                                        else {
                                            if (event.type == KeyEventType.KeyDown) { if (!edit) press(row, column) }
                                            else if (event.type == KeyEventType.KeyUp) { if (edit) choice = row to column else releaseAfterTap() }
                                            true
                                        }
                                    }.focusable().pointerInput(edit, row, column) {
                                        detectTapGestures(onPress = {
                                            if (!edit) press(row, column)
                                            val completed = tryAwaitRelease()
                                            if (edit && completed) choice = row to column else if (completed) releaseAfterTap() else release()
                                        })
                                    }, color = if (held == (row to column)) Color(0xff707074) else Color(0xff2e2e30), shape = androidx.compose.foundation.shape.RoundedCornerShape(1.dp)) {
                                    Text(text, Modifier.padding(1.dp), color = Color.White, fontSize = 9.sp, lineHeight = 10.sp, textAlign = TextAlign.Center, maxLines = 3)
                                }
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
