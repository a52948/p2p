package com.p2pwg.app

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.Typeface
import android.util.AttributeSet
import android.view.View
import kotlin.math.max
import kotlin.math.min

private fun formatBytes(bytes: Double): String {
    val b = max(0.0, bytes)
    return when {
        b < 1024.0 -> "${b.toLong()} B"
        b < 1024.0 * 1024.0 -> String.format(java.util.Locale.US, "%.1f KB", b / 1024.0)
        b < 1024.0 * 1024.0 * 1024.0 -> String.format(java.util.Locale.US, "%.2f MB", b / (1024.0 * 1024.0))
        else -> String.format(java.util.Locale.US, "%.2f GB", b / (1024.0 * 1024.0 * 1024.0))
    }
}

private fun drawCardShell(canvas: Canvas, w: Float, h: Float, dp: Float, title: String, iconType: Int) {
    val bgPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        style = Paint.Style.FILL
    }
    val borderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#E2E8F0")
        style = Paint.Style.STROKE
        strokeWidth = 1f * dp
    }
    val r = RectF(0.5f * dp, 0.5f * dp, w - 0.5f * dp, h - 0.5f * dp)
    val rad = 9f * dp
    canvas.drawRoundRect(r, rad, rad, bgPaint)
    canvas.drawRoundRect(r, rad, rad, borderPaint)

    val teal = Color.parseColor("#14B8A6")
    val iconStroke = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = teal
        style = Paint.Style.STROKE
        strokeWidth = 1.6f * dp
        strokeCap = Paint.Cap.ROUND
    }
    val iconFill = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = teal
        style = Paint.Style.FILL
    }
    when (iconType) {
        0 -> { // gauge
            val ar = RectF(7f * dp, 8f * dp, 17f * dp, 17f * dp)
            canvas.drawArc(ar, 180f, 180f, false, iconStroke)
            canvas.drawLine(12f * dp, 12.5f * dp, 15.2f * dp, 9.5f * dp, iconStroke)
        }
        1 -> { // bars
            canvas.drawRect(7.5f * dp, 12f * dp, 9.5f * dp, 16.5f * dp, iconFill)
            canvas.drawRect(11f * dp, 10f * dp, 13f * dp, 16.5f * dp, iconFill)
            canvas.drawRect(14.5f * dp, 7.5f * dp, 16.5f * dp, 16.5f * dp, iconFill)
        }
        else -> { // pie
            val pr = RectF(7.5f * dp, 7.5f * dp, 16.5f * dp, 16.5f * dp)
            canvas.drawArc(pr, 90f, 180f, true, iconFill)
            val pr2 = RectF(8.3f * dp, 6.8f * dp, 17.3f * dp, 15.8f * dp)
            canvas.drawArc(pr2, 270f, 90f, true, iconFill)
            val pr3 = RectF(8.3f * dp, 8.2f * dp, 17.3f * dp, 17.2f * dp)
            canvas.drawArc(pr3, 0f, 90f, true, iconFill)
        }
    }

    val titlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.parseColor("#0F172A")
        textSize = 11.5f * dp
        typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
    }
    canvas.drawText(title, 20f * dp, 16f * dp, titlePaint)
}

class SpeedCardView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null
) : View(context, attrs) {
    private val txHist = ArrayList<Double>()
    private val rxHist = ArrayList<Double>()
    private var txBps = 0.0
    private var rxBps = 0.0

    fun update(tx: Double, rx: Double, pushHistory: Boolean) {
        txBps = max(0.0, tx)
        rxBps = max(0.0, rx)
        if (pushHistory) {
            txHist.add(txBps)
            rxHist.add(rxBps)
            while (txHist.size > 36) txHist.removeAt(0)
            while (rxHist.size > 36) rxHist.removeAt(0)
        }
        invalidate()
    }

    fun reset() {
        txBps = 0.0
        rxBps = 0.0
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val dp = resources.displayMetrics.density
        val w = width.toFloat()
        val h = height.toFloat()
        drawCardShell(canvas, w, h, dp, "网络速度", 0)

        val left = 8f * dp
        val right = w - 8f * dp
        val top = 26f * dp
        val bottom = h - 34f * dp
        val chartW = max(10f, right - left)
        val chartH = max(10f, bottom - top)

        val basePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#E2E8F0")
            strokeWidth = 1f * dp
        }
        canvas.drawLine(left, bottom, right, bottom, basePaint)

        var maxVal = 1024.0
        for (v in txHist) if (v > maxVal) maxVal = v
        for (v in rxHist) if (v > maxVal) maxVal = v
        maxVal *= 1.15

        val txPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#F05A4E")
            style = Paint.Style.STROKE
            strokeWidth = 1.6f * dp
        }
        val rxPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#5CB85C")
            style = Paint.Style.STROKE
            strokeWidth = 1.6f * dp
        }

        if (txHist.size >= 2) {
            val pTx = Path()
            val step = chartW / (txHist.size - 1)
            for (i in txHist.indices) {
                val x = left + i * step
                val y = bottom - (txHist[i] / maxVal).toFloat() * (chartH - 2f * dp)
                if (i == 0) pTx.moveTo(x, y) else pTx.lineTo(x, y)
            }
            canvas.drawPath(pTx, txPaint)
        } else {
            canvas.drawLine(left, bottom - 1f * dp, right, bottom - 1f * dp, txPaint)
        }

        if (rxHist.size >= 2) {
            val pRx = Path()
            val step = chartW / (rxHist.size - 1)
            for (i in rxHist.indices) {
                val x = left + i * step
                val y = bottom - (rxHist[i] / maxVal).toFloat() * (chartH - 2f * dp)
                if (i == 0) pRx.moveTo(x, y) else pRx.lineTo(x, y)
            }
            canvas.drawPath(pRx, rxPaint)
        } else {
            canvas.drawLine(left, bottom, right, bottom, rxPaint)
        }

        val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#475569")
            textSize = 9.5f * dp
        }
        val upPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#F05A4E")
            textSize = 9.5f * dp
        }
        val dnPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#5CB85C")
            textSize = 9.5f * dp
        }
        val y1 = h - 20f * dp
        val y2 = h - 8f * dp
        canvas.drawText("↑", 8f * dp, y1, upPaint)
        canvas.drawText("${formatBytes(txBps)}/s", 16f * dp, y1, textPaint)
        canvas.drawText("↓", 8f * dp, y2, dnPaint)
        canvas.drawText("${formatBytes(rxBps)}/s", 16f * dp, y2, textPaint)
    }
}

class QualityCardView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null
) : View(context, attrs) {
    private var rttMs: Long = -1
    private var lossPct: Double = 0.0
    private var active: Boolean = false

    fun update(isActive: Boolean, rtt: Long, loss: Double) {
        active = isActive
        rttMs = rtt
        lossPct = min(100.0, max(0.0, loss))
        invalidate()
    }

    fun reset() {
        active = false
        rttMs = -1
        lossPct = 0.0
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val dp = resources.displayMetrics.density
        val w = width.toFloat()
        val h = height.toFloat()
        drawCardShell(canvas, w, h, dp, "网络质量", 1)

        val ringSize = min(40f * dp, w - 24f * dp)
        val cx = w / 2f
        val top = 26f * dp
        val rect = RectF(cx - ringSize / 2f, top, cx + ringSize / 2f, top + ringSize)
        val stroke = 7.5f * dp

        val pGray = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#DCDFE6")
            style = Paint.Style.STROKE
            strokeWidth = stroke
        }
        val pGreen = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#67C23A")
            style = Paint.Style.STROKE
            strokeWidth = stroke
        }
        val pRed = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#F56C6C")
            style = Paint.Style.STROKE
            strokeWidth = stroke
        }

        if (!active || rttMs < 0) {
            canvas.drawOval(rect, pGray)
        } else {
            val lossSweep = (lossPct * 3.6).toFloat().coerceIn(0f, 360f)
            val okSweep = 360f - lossSweep
            if (okSweep > 0f) canvas.drawArc(rect, -90f, okSweep, false, pGreen)
            if (lossSweep > 0f) canvas.drawArc(rect, -90f + okSweep, lossSweep, false, pRed)
        }

        val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#475569")
            textSize = 9.5f * dp
        }
        val dotGreen = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.parseColor("#67C23A"); textSize = 9f * dp }
        val dotRed = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.parseColor("#F56C6C"); textSize = 9f * dp }
        val y1 = h - 20f * dp
        val y2 = h - 8f * dp
        val rttText = if (active && rttMs >= 0) "$rttMs ms" else "-- ms"
        val lossText = String.format(java.util.Locale.US, "%.2f%%", if (active) lossPct else 0.0)
        canvas.drawText("●", 8f * dp, y1, dotGreen)
        canvas.drawText("延迟 $rttText", 17f * dp, y1, textPaint)
        canvas.drawText("▲", 8f * dp, y2, dotRed)
        canvas.drawText("丢包 $lossText", 17f * dp, y2, textPaint)
    }
}

class TrafficCardView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null
) : View(context, attrs) {
    private var txTotal: Long = 0
    private var rxTotal: Long = 0

    fun update(tx: Long, rx: Long) {
        txTotal = max(0L, tx)
        rxTotal = max(0L, rx)
        invalidate()
    }

    fun reset() {
        txTotal = 0L
        rxTotal = 0L
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val dp = resources.displayMetrics.density
        val w = width.toFloat()
        val h = height.toFloat()
        drawCardShell(canvas, w, h, dp, "流量统计", 2)

        val ringSize = min(40f * dp, w - 24f * dp)
        val cx = w / 2f
        val top = 26f * dp
        val rect = RectF(cx - ringSize / 2f, top, cx + ringSize / 2f, top + ringSize)
        val stroke = 7.5f * dp

        val pUp = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#26C6DA")
            style = Paint.Style.STROKE
            strokeWidth = stroke
        }
        val pDn = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#42A5F5")
            style = Paint.Style.STROKE
            strokeWidth = stroke
        }

        val total = txTotal.toDouble() + rxTotal.toDouble()
        if (total <= 0.0) {
            canvas.drawArc(rect, 182f, 176f, false, pDn)
            canvas.drawArc(rect, 2f, 176f, false, pUp)
        } else {
            val upSweep = (txTotal.toDouble() / total * 360.0).toFloat()
            val dnSweep = 360f - upSweep
            if (upSweep > 2f && dnSweep > 2f) {
                canvas.drawArc(rect, 0f, upSweep - 2f, false, pUp)
                canvas.drawArc(rect, upSweep, dnSweep - 2f, false, pDn)
            } else if (upSweep >= dnSweep) {
                canvas.drawOval(rect, pUp)
            } else {
                canvas.drawOval(rect, pDn)
            }
        }

        val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#475569")
            textSize = 9.5f * dp
        }
        val upPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.parseColor("#26C6DA"); textSize = 9.5f * dp }
        val dnPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.parseColor("#42A5F5"); textSize = 9.5f * dp }
        val y1 = h - 20f * dp
        val y2 = h - 8f * dp
        canvas.drawText("↑", 8f * dp, y1, upPaint)
        canvas.drawText(formatBytes(txTotal.toDouble()), 16f * dp, y1, textPaint)
        canvas.drawText("↓", 8f * dp, y2, dnPaint)
        canvas.drawText(formatBytes(rxTotal.toDouble()), 16f * dp, y2, textPaint)
    }
}
