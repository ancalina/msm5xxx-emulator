package org.msm5xxx.emulator

import android.view.View
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import java.util.function.Consumer

internal object KeypadPages {
    @JvmStatic fun create(activity: MainActivity, keypad: View, setRelease: Consumer<() -> Unit>): View =
        ComposeView(activity).apply {
            setContent { AppTheme {
                val pager = rememberPagerState(pageCount = { 2 })
                val release = remember { arrayOfNulls<() -> Unit>(1) }
                SideEffect { setRelease.accept { release[0]?.invoke() } }
                LaunchedEffect(Unit) { pager.scrollToPage(0) }
                LaunchedEffect(pager.currentPage) {
                    if (pager.currentPage == 0) release[0]?.invoke() else activity.releaseForMatrix()
                }
                Column(Modifier.fillMaxSize().background(Color.Black)) {
                    HorizontalPager(state = pager, modifier = Modifier.weight(1f)) { page ->
                        if (page == 0) AndroidView(factory = { keypad }, modifier = Modifier.fillMaxSize())
                        else if (pager.currentPage == 1 && activity.matrixSessionAvailable()) MatrixPage(activity) { release[0] = it }
                        else Text(stringResource(R.string.matrix_unavailable), color = Color.White)
                    }
                    val description = stringResource(if (pager.currentPage == 0) R.string.keypad_page else R.string.matrix_title)
                    Text(if (pager.currentPage == 0) "● ○" else "○ ●", color = Color.White,
                        modifier = Modifier.align(Alignment.CenterHorizontally).semantics { contentDescription = description })
                }
            } }
        }
}
