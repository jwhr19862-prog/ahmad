package sa.ahmed.avalon

import java.util.Locale

/**
 * وحدة التحقق الآمن من معرّفات DID (UDS 0x22 ReadDataByIdentifier)
 * وقراءة معرّفات المعايرة (Mode 09) مع فك رموز الاستجابة السلبية (NRC)
 * وإصلاح ترتيب النصوص المختلطة عربي/إنجليزي (BiDi LTR Isolate).
 *
 * تنبيه: جميع الأوامر المرسلة هنا للقراءة فقط (Read-Only).
 * لا تُنفذ أوامر الكتابة أو الأمان أو البرمجة (0x27 / 0x2E / 0x34 / 0x36 / 0x37) عبر ELM327.
 */
internal object DidVerifierAndUdsReference {

    data class DidProbeResult(
        val txHeader: String,
        val rxHeader: String,
        val did: String,
        val supported: Boolean,
        val positiveHexPayload: String?,
        val negativeResponseCode: String?,
        val statusMessageAr: String,
        val rawResponse: String
    )

    data class UdsNrcEntry(
        val code: String,
        val nameEn: String,
        val meaningAr: String
    )

    // تغليف الرموز الإنجليزية لمنع تلخبط ترتيب السطور داخل النص العربي (RTL/BiDi)
    fun ltr(value: String): String = "\u2066$value\u2069"

    // أشهر رموز الاستجابة السلبية القياسية (ISO 14229-1 NRC)
    val nrcTable: Map<String, UdsNrcEntry> = listOf(
        UdsNrcEntry("10", "generalReject", "رفض عام من الوحدة"),
        UdsNrcEntry("11", "serviceNotSupported", "الخدمة غير مدعومة في هذه الوحدة"),
        UdsNrcEntry("12", "subFunctionNotSupported", "الوظيفة الفرعية غير مدعومة"),
        UdsNrcEntry("13", "incorrectMessageLengthOrInvalidFormat", "طول الرسالة أو الصيغة غير صحيحة"),
        UdsNrcEntry("22", "conditionsNotCorrect", "شروط المركبة غير مناسبة لتنفيذ الطلب"),
        UdsNrcEntry("31", "requestOutOfRange", "المعرّف DID غير مدعوم أو خارج النطاق لهذه المركبة"),
        UdsNrcEntry("33", "securityAccessDenied", "مرفوض — يتطلب مصادقة أمان مصنعية (0x27 Seed/Key)"),
        UdsNrcEntry("78", "responsePending", "الطلب قيد المعالجة — انتظر الرد النهائي"),
        UdsNrcEntry("7F", "serviceNotSupportedInActiveSession", "الخدمة غير مدعومة في الجلسة الحالية")
    ).associateBy { it.code }

    /**
     * يبني أمر UDS 0x22 آمن (قراءة فقط) بعد التحقق من صيغة الـ DID (4 خانات Hex).
     */
    fun buildReadDidCommand(didHex: String): String? {
        val clean = didHex.trim().uppercase(Locale.US).removePrefix("0X")
        if (!Regex("^[0-9A-F]{4}$").matches(clean)) return null
        return "22$clean"
    }

    /**
     * يحلل رد الوحدة على طلب 22XXXX:
     * - رد إيجابي: يبدأ بـ 62 + DID
     * - رد سلبي: يبدأ بـ 7F 22 + NRC
     */
    fun parseReadDidResponse(
        txHeader: String,
        rxHeader: String,
        didHex: String,
        rawResponse: String
    ): DidProbeResult {
        val did = didHex.trim().uppercase(Locale.US).removePrefix("0X")
        val compact = rawResponse.uppercase(Locale.US).replace(Regex("[^0-9A-F]"), "")

        val positiveMarker = "62$did"
        val posIndex = compact.indexOf(positiveMarker)
        if (posIndex >= 0) {
            val payload = compact.substring(posIndex + positiveMarker.length)
            return DidProbeResult(
                txHeader = txHeader,
                rxHeader = rxHeader,
                did = did,
                supported = true,
                positiveHexPayload = payload,
                negativeResponseCode = null,
                statusMessageAr = "تم التحقق: المعرّف ${ltr("0x$did")} مدعوم ويُرجع بيانات (${ltr("${payload.length / 2} bytes")}).",
                rawResponse = rawResponse
            )
        }

        val negativeMarker = "7F22"
        val negIndex = compact.indexOf(negativeMarker)
        if (negIndex >= 0 && compact.length >= negIndex + 6) {
            val nrc = compact.substring(negIndex + 4, negIndex + 6)
            val meaning = nrcTable[nrc]?.meaningAr ?: "رفض غير معروف من الوحدة"
            return DidProbeResult(
                txHeader = txHeader,
                rxHeader = rxHeader,
                did = did,
                supported = false,
                positiveHexPayload = null,
                negativeResponseCode = nrc,
                statusMessageAr = "مرفوض بـ ${ltr("NRC 0x$nrc")}: $meaning",
                rawResponse = rawResponse
            )
        }

        return DidProbeResult(
            txHeader = txHeader,
            rxHeader = rxHeader,
            did = did,
            supported = false,
            positiveHexPayload = null,
            negativeResponseCode = null,
            statusMessageAr = "لم يتم التحقق من ${ltr("0x$did")} (لا يوجد رد ${ltr("62$did")} أو ${ltr("7F22")}).",
            rawResponse = rawResponse
        )
    }

    /**
     * يتحقق من صيغة رقم الهيكل VIN القياسي (17 محرفاً بدون I, O, Q).
     */
    fun validateVin(vin: String): Pair<Boolean, String> {
        val clean = vin.trim().uppercase(Locale.US)
        return when {
            clean.length != 17 ->
                false to "طول ${ltr("VIN")} غير مكتمل (${clean.length} من 17 محرفًا): ${ltr(clean)}"
            !Regex("^[A-HJ-NPR-Z0-9]{17}$").matches(clean) ->
                false to "يحتوي ${ltr("VIN")} على محارف غير قياسية: ${ltr(clean)}"
            else ->
                true to "${ltr("VIN")} صحيح ومطابق للمعيار القياسي: ${ltr(clean)}"
        }
    }

    /**
     * دالة تنفيذ فحص DID داخل MainActivity.kt (مثال جاهز للربط):
     *
     * private fun verifyDid(tx: String, rx: String, didHex: String) {
     *     val cmd = DidVerifierAndUdsReference.buildReadDidCommand(didHex)
     *         ?: return showResult("تحقق DID", "صيغة المعرّف غير صحيحة؛ أدخل 4 خانات Hex.")
     *     runOperation("تحقق DID 0x$didHex", {
     *         withCanTarget(tx, rx) { command(cmd, 3500) }
     *     }) { raw ->
     *         val res = DidVerifierAndUdsReference.parseReadDidResponse(tx, rx, didHex, raw)
     *         showResult("نتيجة التحقق • ${DidVerifierAndUdsReference.ltr("0x${res.did}")}", res.statusMessageAr + "\n\n" + res.rawResponse)
     *     }
     * }
     */
    fun formatCleanUdsScreen(): String = buildString {
        appendLine("هذا التطبيق يرسل أوامر القراءة والتحقق الآمن فقط، ولا يرسل أوامر كتابة أو برمجة ${ltr("ECU")}.")
        appendLine()
        appendLine(ltr("0x22 • ReadDataByIdentifier"))
        appendLine("قراءة والتحقق من معرّف ${ltr("DID")} (يلزم التحقق لكل مركبة عبر رد ${ltr("62 + DID")}).")
        appendLine()
        appendLine(ltr("0x10 / 0x11 • Session / Reset"))
        appendLine("تغيير الجلسة أو إعادة تشغيل الوحدة؛ غير مفعّلين لحماية المركبة.")
        appendLine()
        appendLine(ltr("0x27 • SecurityAccess"))
        appendLine("مصادقة أمان ${ltr("Seed / Key")} خاصة بالمصنّع؛ لا تُخمّن.")
        appendLine()
        appendLine(ltr("0x2E / 0x31 • Write / Routine"))
        appendLine("كتابة بيانات أو تشغيل إجراءات داخل ${ltr("ECU")}؛ غير مفعّلين.")
        appendLine()
        appendLine(ltr("0x34 / 0x36 / 0x37 • Reflash"))
        appendLine("تنزيل ونقل وإنهاء ملف برمجي؛ تتطلب ${ltr("Techstream + J2534 + .cuw")} ومثبت جهد.")
        appendLine()
        appendLine("معرّفات التحقق القياسية الآمنة (Mode 09):")
        appendLine("• ${ltr("0902")} — رقم الهيكل ${ltr("VIN")} (17 محرفًا)")
        appendLine("• ${ltr("0904")} — معرّف المعايرة ${ltr("CalID")}")
        appendLine("• ${ltr("0906")} — رقم التحقق ${ltr("CVN")}")
        appendLine("• ${ltr("090A")} — اسم الوحدة ${ltr("ECU Name")}")
        appendLine()
        appendLine("ملاحظة: رموز ${ltr("NRC")} الشائعة عند فشل ${ltr("0x22")}:")
        nrcTable.values.forEach { n ->
            appendLine("• ${ltr("0x${n.code}")} — ${n.meaningAr}")
        }
    }
}
