package sa.ahmed.avalon

/**
 * قاعدة البيانات الموحّدة لأكواد Toyota Avalon 2015 (2GR-FE / U660E)
 * تشمل: 88 كود P/C/B/U فريد، وخدمات UDS القياسية (ISO 14229)، وإجراءات البرمجة الرسمية.
 * تنبيه أمان: خدمات الكتابة والأمان والبرمجة (27/2E/34/36/37) للعرض والتوثيق فقط، ولا تُرسل عشوائياً عبر ELM327.
 */
internal data class DiagnosticCodeEntry(
    val code: String,
    val system: String,
    val description: String,
    val module: String,
    val tx: String,
    val rx: String,
    val command: String,
    val source: String,
    val verificationStatus: String
)

internal data class UdsServiceEntry(
    val sid: String,
    val subfunctions: String,
    val name: String,
    val description: String,
    val safetyLevel: String,
    val elm327AutoSendAllowed: Boolean
)

internal data class ProgrammingProcedureEntry(
    val id: String,
    val module: String,
    val title: String,
    val toolRequired: String,
    val preconditions: String,
    val elm327Supported: Boolean
)

internal object AvalonCodesRepository {
    // إجمالي أكواد الأعطال الفريدة: 88 (P=71, C=2, B=7, U=8)
    val dtcEntries: Map<String, DiagnosticCodeEntry> = mapOf(
        "B1650" to DiagnosticCodeEntry("B1650", "Body (SRS Airbag)", "خلل في نظام تصنيف الراكب الأمامي (Occupant Classification System)", "SRS", "780", "788", "1902FF", "toyota_srs_reference", "VERIFIED_TOYOTA_ENHANCED"),
        "B1800" to DiagnosticCodeEntry("B1800", "Body (SRS Airbag)", "قصر في دائرة وسادة السائق (D Squib Short)", "SRS", "780", "788", "1902FF", "toyota_srs_reference", "VERIFIED_TOYOTA_ENHANCED"),
        "B1801" to DiagnosticCodeEntry("B1801", "Body (SRS Airbag)", "دائرة مفتوحة في وسادة السائق (D Squib Open)", "SRS", "780", "788", "1902FF", "toyota_srs_reference", "VERIFIED_TOYOTA_ENHANCED"),
        "B1811" to DiagnosticCodeEntry("B1811", "Body (SRS Airbag)", "دائرة مفتوحة في المرحلة الثانية لوسادة السائق (2nd Step Open)", "SRS", "780", "788", "1902FF", "toyota_srs_reference", "VERIFIED_TOYOTA_ENHANCED"),
        "B1812" to DiagnosticCodeEntry("B1812", "Body (SRS Airbag)", "قصر إلى الأرض في المرحلة الثانية لوسادة السائق", "SRS", "780", "788", "1902FF", "toyota_srs_reference", "VERIFIED_TOYOTA_ENHANCED"),
        "B1863" to DiagnosticCodeEntry("B1863", "Body (SRS Airbag)", "قصر إلى الموجب (+B) في دائرة وسادة الركبة للسائق", "SRS", "780", "788", "1902FF", "toyota_srs_reference", "VERIFIED_TOYOTA_ENHANCED"),
        "B1875" to DiagnosticCodeEntry("B1875", "Body (SRS Airbag)", "قصر في دائرة وسادة مقعد الراكب الأمامي", "SRS", "780", "788", "1902FF", "toyota_srs_reference", "VERIFIED_TOYOTA_ENHANCED"),
        "C1201" to DiagnosticCodeEntry("C1201", "Chassis (ABS/VSC)", "كود مؤشر (Pointer): خلل في نظام التحكم بالمحرك ECM يظهر في ABS/VSC", "ABS_VSC", "7B0", "7B8", "1902FF", "toyota_abs_reference", "VERIFIED_TOYOTA_ENHANCED"),
        "C1241" to DiagnosticCodeEntry("C1241", "Chassis (ABS/VSC)", "جهد بطارية منخفض أو مرتفع بشكل غير طبيعي لوحدة Skid Control / ABS", "ABS_VSC", "7B0", "7B8", "1902FF", "toyota_abs_reference", "VERIFIED_TOYOTA_ENHANCED"),
        "P0015" to DiagnosticCodeEntry("P0015", "Powertrain (2GR-FE)", "تأخر مفرط في توقيت عمود الكامات B – بنك 1 (العادم VVT-i)", "ECM", "7E0", "7E8", "03 / 07 / 0A", "toyota_2gr_fe_reference", "VERIFIED_SAE_TOYOTA"),
        "P0017" to DiagnosticCodeEntry("P0017", "Powertrain (2GR-FE)", "عدم تطابق إشارة عمود الكرنك مع الكامات – بنك 1 حساس B", "ECM", "7E0", "7E8", "03 / 07 / 0A", "toyota_2gr_fe_reference", "VERIFIED_SAE_TOYOTA"),
        "P0047" to DiagnosticCodeEntry("P0047", "Powertrain (ECM/OBD-II)", "جهد منخفض بدائرة التحكم بضغط الشحن (يرتبط غالبًا بمحركات مزودة بشاحن)", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0100" to DiagnosticCodeEntry("P0100", "Powertrain (ECM/OBD-II)", "خلل في دائرة قياس تدفق الهواء", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0105" to DiagnosticCodeEntry("P0105", "Powertrain (ECM/OBD-II)", "خلل في دائرة حساس ضغط مجمع السحب", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0106" to DiagnosticCodeEntry("P0106", "Powertrain (ECM/OBD-II)", "قراءة ضغط مجمع السحب خارج النطاق المتوقع", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0107" to DiagnosticCodeEntry("P0107", "Powertrain (ECM/OBD-II)", "جهد منخفض في دائرة حساس ضغط مجمع السحب", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0108" to DiagnosticCodeEntry("P0108", "Powertrain (ECM/OBD-II)", "جهد مرتفع في دائرة حساس ضغط مجمع السحب", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0110" to DiagnosticCodeEntry("P0110", "Powertrain (ECM/OBD-II)", "خلل في دائرة حساس حرارة هواء السحب", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0113" to DiagnosticCodeEntry("P0113", "Powertrain (ECM/OBD-II)", "جهد مرتفع غير طبيعي في حساس حرارة هواء السحب", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0115" to DiagnosticCodeEntry("P0115", "Powertrain (ECM/OBD-II)", "خلل في دائرة حساس حرارة سائل التبريد", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0116" to DiagnosticCodeEntry("P0116", "Powertrain (ECM/OBD-II)", "نطاق أداء حساس حرارة سائل التبريد غير صحيح", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0117" to DiagnosticCodeEntry("P0117", "Powertrain (ECM/OBD-II)", "جهد منخفض في حساس حرارة سائل التبريد", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0118" to DiagnosticCodeEntry("P0118", "Powertrain (ECM/OBD-II)", "جهد مرتفع في حساس حرارة سائل التبريد", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0120" to DiagnosticCodeEntry("P0120", "Powertrain (ECM/OBD-II)", "خلل في دائرة حساس موضع الخانق", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0128" to DiagnosticCodeEntry("P0128", "Powertrain (ECM/OBD-II)", "حرارة سائل التبريد أقل من درجة التحكّم؛ افحص الثرموستات", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0130" to DiagnosticCodeEntry("P0130", "Powertrain (ECM/OBD-II)", "خلل في دائرة حساس الأكسجين", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0133" to DiagnosticCodeEntry("P0133", "Powertrain (ECM/OBD-II)", "استجابة بطيئة لحساس الأكسجين في البنك 1", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0135" to DiagnosticCodeEntry("P0135", "Powertrain (ECM/OBD-II)", "خلل في التسخين الخاص بحساس الأكسجين للبنك 1", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0141" to DiagnosticCodeEntry("P0141", "Powertrain (ECM/OBD-II)", "خلل في تسخين حساس الأكسجين للبنك 1 الحساس الثاني", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0171" to DiagnosticCodeEntry("P0171", "Powertrain (ECM/OBD-II)", "خليط الوقود والهواء فقير في البنك 1", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0172" to DiagnosticCodeEntry("P0172", "Powertrain (ECM/OBD-II)", "خليط الوقود والهواء غني في البنك 1", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0174" to DiagnosticCodeEntry("P0174", "Powertrain (ECM/OBD-II)", "خليط الوقود والهواء فقير في البنك 2", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0221" to DiagnosticCodeEntry("P0221", "Powertrain (ECM/OBD-II)", "خلل في نطاق أو أداء حساس الخانق", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0300" to DiagnosticCodeEntry("P0300", "Powertrain (ECM/OBD-II)", "اكتشاف اختلال احتراق عشوائي أو متعدد", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0301" to DiagnosticCodeEntry("P0301", "Powertrain (ECM/OBD-II)", "اختلال احتراق في الأسطوانة 1", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0302" to DiagnosticCodeEntry("P0302", "Powertrain (ECM/OBD-II)", "اختلال احتراق في الأسطوانة 2", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0303" to DiagnosticCodeEntry("P0303", "Powertrain (ECM/OBD-II)", "اختلال احتراق في الأسطوانة 3", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0304" to DiagnosticCodeEntry("P0304", "Powertrain (ECM/OBD-II)", "اختلال احتراق في الأسطوانة 4", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0305" to DiagnosticCodeEntry("P0305", "Powertrain (ECM/OBD-II)", "اختلال احتراق في الأسطوانة 5", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0306" to DiagnosticCodeEntry("P0306", "Powertrain (ECM/OBD-II)", "اختلال احتراق في الأسطوانة 6", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0351" to DiagnosticCodeEntry("P0351", "Powertrain (2GR-FE)", "خلل في دائرة كويل الإشعال A (الأسطوانة 1)", "ECM", "7E0", "7E8", "03 / 07 / 0A", "toyota_2gr_fe_reference", "VERIFIED_SAE_TOYOTA"),
        "P0352" to DiagnosticCodeEntry("P0352", "Powertrain (2GR-FE)", "خلل في دائرة كويل الإشعال B (الأسطوانة 2)", "ECM", "7E0", "7E8", "03 / 07 / 0A", "toyota_2gr_fe_reference", "VERIFIED_SAE_TOYOTA"),
        "P0353" to DiagnosticCodeEntry("P0353", "Powertrain (2GR-FE)", "خلل في دائرة كويل الإشعال C (الأسطوانة 3)", "ECM", "7E0", "7E8", "03 / 07 / 0A", "toyota_2gr_fe_reference", "VERIFIED_SAE_TOYOTA"),
        "P0354" to DiagnosticCodeEntry("P0354", "Powertrain (2GR-FE)", "خلل في دائرة كويل الإشعال D (الأسطوانة 4)", "ECM", "7E0", "7E8", "03 / 07 / 0A", "toyota_2gr_fe_reference", "VERIFIED_SAE_TOYOTA"),
        "P0355" to DiagnosticCodeEntry("P0355", "Powertrain (2GR-FE)", "خلل في دائرة كويل الإشعال E (الأسطوانة 5)", "ECM", "7E0", "7E8", "03 / 07 / 0A", "toyota_2gr_fe_reference", "VERIFIED_SAE_TOYOTA"),
        "P0356" to DiagnosticCodeEntry("P0356", "Powertrain (2GR-FE)", "خلل في دائرة كويل الإشعال F (الأسطوانة 6)", "ECM", "7E0", "7E8", "03 / 07 / 0A", "toyota_2gr_fe_reference", "VERIFIED_SAE_TOYOTA"),
        "P0420" to DiagnosticCodeEntry("P0420", "Powertrain (ECM/OBD-II)", "كفاءة المحول الحفاز أقل من الحد في البنك 1", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0430" to DiagnosticCodeEntry("P0430", "Powertrain (ECM/OBD-II)", "كفاءة المحول الحفاز أقل من الحد في البنك 2", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0440" to DiagnosticCodeEntry("P0440", "Powertrain (ECM/OBD-II)", "خلل في نظام التحكم بأبخرة الوقود", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0441" to DiagnosticCodeEntry("P0441", "Powertrain (ECM/OBD-II)", "تدفق تطهير أبخرة الوقود غير صحيح", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0442" to DiagnosticCodeEntry("P0442", "Powertrain (ECM/OBD-II)", "تسرّب صغير في نظام أبخرة الوقود", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0455" to DiagnosticCodeEntry("P0455", "Powertrain (ECM/OBD-II)", "تسرّب كبير في نظام أبخرة الوقود", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0500" to DiagnosticCodeEntry("P0500", "Powertrain (ECM/OBD-II)", "خلل في إشارة حساس سرعة السيارة", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0504" to DiagnosticCodeEntry("P0504", "Powertrain (ECM/OBD-II)", "خلل في توصيل مفتاح فرامل القدمين", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0606" to DiagnosticCodeEntry("P0606", "Powertrain (ECM/OBD-II)", "خلل داخلي في وحدة ECM/PCM", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0617" to DiagnosticCodeEntry("P0617", "Powertrain (ECM/OBD-II)", "جهد بدء التشغيل مرتفع جدًا؛ افحص دائرة المفتاح/الاستارت", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0657" to DiagnosticCodeEntry("P0657", "Powertrain (ECM/OBD-II)", "خلل في مصدر الجهد المرجعي للوحدة", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0700" to DiagnosticCodeEntry("P0700", "Powertrain (ECM/OBD-II)", "وحدة ناقل الحركة تطلب فحصًا؛ يلزم جهاز يدعم TCM لقراءة التفاصيل", "ECM", "7E0", "7E8", "03 / 07 / 0A", "avalon_app_existing", "VERIFIED_STANDARD_OBD2"),
        "P0711" to DiagnosticCodeEntry("P0711", "Transmission (U660E)", "أداء/نطاق حساس حرارة زيت القير ATF (Sensor A)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0712" to DiagnosticCodeEntry("P0712", "Transmission (U660E)", "جهد منخفض في دائرة حساس حرارة زيت القير ATF", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0715" to DiagnosticCodeEntry("P0715", "Transmission (U660E)", "خلل في دائرة حساس سرعة الدخل/التوربين (NT)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0717" to DiagnosticCodeEntry("P0717", "Transmission (U660E)", "انقطاع إشارة حساس سرعة الدخل (NT)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0724" to DiagnosticCodeEntry("P0724", "Transmission (U660E)", "جهد مرتفع في دائرة مفتاح الفرامل B", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0741" to DiagnosticCodeEntry("P0741", "Transmission (U660E)", "أداء صمام قفل محول العزم (TCC / SL)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0746" to DiagnosticCodeEntry("P0746", "Transmission (U660E)", "أداء صمام التحكم بالضغط A (SL1)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0748" to DiagnosticCodeEntry("P0748", "Transmission (U660E)", "خلل كهربائي في صمام التحكم بالضغط A (SL1)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0776" to DiagnosticCodeEntry("P0776", "Transmission (U660E)", "أداء صمام التحكم بالضغط B (SL2)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0778" to DiagnosticCodeEntry("P0778", "Transmission (U660E)", "خلل كهربائي في صمام التحكم بالضغط B (SL2)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0791" to DiagnosticCodeEntry("P0791", "Transmission (U660E)", "خلل في دائرة حساس سرعة العمود الوسطي A (NC)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0793" to DiagnosticCodeEntry("P0793", "Transmission (U660E)", "لا توجد إشارة من حساس سرعة العمود الوسطي A", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0796" to DiagnosticCodeEntry("P0796", "Transmission (U660E)", "أداء صمام التحكم بالضغط C (SL3)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0798" to DiagnosticCodeEntry("P0798", "Transmission (U660E)", "خلل كهربائي في صمام التحكم بالضغط C (SL3)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P0990" to DiagnosticCodeEntry("P0990", "Transmission (U660E)", "جهد مرتفع في حساس/مفتاح ضغط زيت القير E", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P2714" to DiagnosticCodeEntry("P2714", "Transmission (U660E)", "أداء صمام التحكم بالضغط D (SLT – ضغط الخط الرئيسي)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P2716" to DiagnosticCodeEntry("P2716", "Transmission (U660E)", "خلل كهربائي في صمام التحكم بالضغط D (SLT)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P2757" to DiagnosticCodeEntry("P2757", "Transmission (U660E)", "أداء صمام التحكم بضغط قفل محول العزم (SLU)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P2759" to DiagnosticCodeEntry("P2759", "Transmission (U660E)", "خلل كهربائي في دائرة صمام التحكم (SLU)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P2769" to DiagnosticCodeEntry("P2769", "Transmission (U660E)", "قصر إلى الأرض في دائرة صمام قفل محول العزم (SL)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P2770" to DiagnosticCodeEntry("P2770", "Transmission (U660E)", "دائرة مفتوحة في صمام قفل محول العزم (SL)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "P2808" to DiagnosticCodeEntry("P2808", "Transmission (U660E)", "أداء صمام التحكم بالضغط G (SL4)", "TCM", "7E0", "7E8", "03 / 07 / 0A", "toyota_u660e_reference", "VERIFIED_TOYOTA_U660E"),
        "U0001" to DiagnosticCodeEntry("U0001", "Network (CAN Bus)", "خلل في ناقل الاتصال CAN عالي السرعة (Bus Off)", "CAN_BUS", "7DF", "7E8", "03 / 1902FF", "toyota_can_reference", "VERIFIED_SAE_TOYOTA"),
        "U0100" to DiagnosticCodeEntry("U0100", "Network (CAN Bus)", "فقدان الاتصال مع وحدة التحكم بالمحرك ECM/PCM A", "CAN_BUS", "7DF", "7E8", "03 / 1902FF", "toyota_can_reference", "VERIFIED_SAE_TOYOTA"),
        "U0101" to DiagnosticCodeEntry("U0101", "Network (CAN Bus)", "فقدان الاتصال مع وحدة ناقل الحركة TCM", "CAN_BUS", "7DF", "7E8", "03 / 1902FF", "toyota_can_reference", "VERIFIED_SAE_TOYOTA"),
        "U0121" to DiagnosticCodeEntry("U0121", "Network (CAN Bus)", "فقدان الاتصال مع وحدة ABS", "CAN_BUS", "7DF", "7E8", "03 / 1902FF", "toyota_can_reference", "VERIFIED_SAE_TOYOTA"),
        "U0122" to DiagnosticCodeEntry("U0122", "Network (CAN Bus)", "فقدان الاتصال مع وحدة التحكم بالثبات VSC / Skid Control", "CAN_BUS", "7DF", "7E8", "03 / 1902FF", "toyota_can_reference", "VERIFIED_SAE_TOYOTA"),
        "U0140" to DiagnosticCodeEntry("U0140", "Network (CAN Bus)", "فقدان الاتصال مع وحدة التحكم بالهيكل BCM", "CAN_BUS", "7DF", "7E8", "03 / 1902FF", "toyota_can_reference", "VERIFIED_SAE_TOYOTA"),
        "U0142" to DiagnosticCodeEntry("U0142", "Network (CAN Bus)", "فقدان الاتصال مع وحدة الهيكل الرئيسية Main Body ECU / BCM B", "CAN_BUS", "7DF", "7E8", "03 / 1902FF", "toyota_can_reference", "VERIFIED_SAE_TOYOTA"),
        "U0155" to DiagnosticCodeEntry("U0155", "Network (CAN Bus)", "فقدان الاتصال مع لوحة العدادات Instrument Cluster / Meter", "CAN_BUS", "7DF", "7E8", "03 / 1902FF", "toyota_can_reference", "VERIFIED_SAE_TOYOTA"),
    )

    val udsServices: List<UdsServiceEntry> = listOf(
        UdsServiceEntry("10", "01 (Default) / 02 (Programming) / 03 (Extended)", "DiagnosticSessionControl", "التحكم في نوع جلسة التشخيص أو البرمجة", "CAUTION_SESSION_CONTROL", false),
        UdsServiceEntry("11", "01 (Hard Reset) / 03 (Soft Reset)", "ECUReset", "إعادة تشغيل وحدة التحكم الإلكترونية", "CAUTION_RESET", false),
        UdsServiceEntry("22", "DID (2 bytes)", "ReadDataByIdentifier", "قراءة معرّفات البيانات الحية ومعلومات السوفتوير (DID)", "READ_ONLY_SAFE_WITH_VERIFIED_DID", false),
        UdsServiceEntry("27", "Seed / Key pairs", "SecurityAccess", "مصادقة الأمان المصنعية (خوارزمية Seed/Key خاصة بتويوتا — لا تُخمّن)", "RESTRICTED_OEM_SECURITY", false),
        UdsServiceEntry("2E", "DID + Data", "WriteDataByIdentifier", "كتابة بيانات أو إعدادات داخل الوحدة (يتطلب جلسة موسعة ومصادقة 27)", "WRITE_PROTECTED_DO_NOT_BLIND_SEND", false),
        UdsServiceEntry("31", "01 (Start) / 02 (Stop) / 03 (Results)", "RoutineControl", "تشغيل روتينات المعايرة والفحص النشط داخل الوحدة", "CAUTION_ACTIVE_ROUTINE", false),
        UdsServiceEntry("34", "Format + Address/Size", "RequestDownload", "بدء جلسة تنزيل ملف فيرموير إلى الوحدة (Reflash)", "FLASH_ONLY_J2534_CUW", false),
        UdsServiceEntry("36", "BlockSeq + Data", "TransferData", "نقل كتل بيانات السوفتوير أثناء البرمجة", "FLASH_ONLY_J2534_CUW", false),
        UdsServiceEntry("37", "—", "RequestTransferExit", "إنهاء نقل بيانات الفيرموير والتحقق منها", "FLASH_ONLY_J2534_CUW", false),
    )

    val programmingProcedures: List<ProgrammingProcedureEntry> = listOf(
        ProgrammingProcedureEntry("ECU_REFLASH", "ECM/TCM", "تحديث السوفتوير (ECU Reflash / Calibration Update)", "Toyota TIS Techstream + J2534 Pass-Thru + ملف .cuw رسمي", "مطابقة CalID/CVN عبر 0904/0906 ومثبت جهد بطارية 13.0–13.5V", false),
        ProgrammingProcedureEntry("U660E_RESET_MEMORY", "TCM (U660E)", "إعادة ضبط قيم تعلم القير (Reset Memory)", "Techstream Utility أو جهاز ثنائي الاتجاه", "بعد تغيير زيت WS ATF أو صيانة جسم البلوف/الكلتشات", false),
        ProgrammingProcedureEntry("ZERO_POINT_CAL", "ABS / VSC", "معايرة نقطة الصفر لحساس الانزلاق وزاوية الدركسون", "Techstream Utility", "أرض مستوية + العجلات مستقيمة (بعد ميزان أو صيانة ABS)", false),
        ProgrammingProcedureEntry("TPMS_ID_REG", "TPMS", "تسجيل معرّفات حساسات ضغط الإطارات (ID Registration)", "Techstream Utility", "قراءة معرّفات الحساسات الأربعة قبل البدء (مهلة 5 دقائق)", false),
        ProgrammingProcedureEntry("CUSTOMIZE_SETTINGS", "BCM / Main Body", "تخصيص الإعدادات (Customize)", "Techstream Customize", "أقفال الأبواب، إنارة الداخلية، جرس الحزام، فتح النوافذ، المكيف", false),
        ProgrammingProcedureEntry("SMART_KEY_IMMO", "Entry & Start / Smart Key", "برمجة المفاتيح الذكية والإيموبلايزر", "Techstream + رمز Seed/Passcode مصرح به من TIS", "إثبات ملكية وصلاحية فنية معتمدة", false),
        ProgrammingProcedureEntry("THROTTLE_IDLE_RELEARN", "ECM (2GR-FE)", "إعادة تعلم الخانق وخمول المحرك (Idle Relearn)", "إجراء يدوي أو Techstream", "بعد تنظيف البوابة أو فصل البطارية حتى وصول المحرك لحرارة التشغيل", false),
    )

    fun describe(code: String): String =
        dtcEntries[code.uppercase()]?.description
            ?: "لا يتوفر شرح محلي لهذا الرمز؛ تحقّق من مرجع صيانة موثوق."

    fun formatProgrammingReference(): String = buildString {
        appendLine("خدمات UDS القياسية (ISO 14229) — مرجع فقط:")
        udsServices.forEach { s ->
            appendLine("• 0x${s.sid} ${s.name} [${s.subfunctions}]")
            appendLine("  ${s.description} (${s.safetyLevel})")
        }
        appendLine()
        appendLine("إجراءات البرمجة والمعايرة لـ Avalon 2015:")
        programmingProcedures.forEach { p ->
            appendLine("• ${p.title} (${p.module})")
            appendLine("  الأداة: ${p.toolRequired}")
            appendLine("  الشرط: ${p.preconditions}")
        }
        appendLine()
        appendLine("ملاحظة أمان: عمليات الكتابة وتحديث الفيرموير (Reflash) تتطلب Techstream وكيبل J2534 وملفات .cuw رسمية ومثبت جهد، ولا تُنفذ بأوامر ELM327 مباشرة.")
    }

    // تنبيه: 7E9 مسجل كعنوان استقبال فقط من ملف السجل ولم يُؤكد عنوان الإرسال TX بعد
    // تنبيه: VIN في ملف السجل (T1BK1EB8FU175936) مكوّن من 16 محرفاً فقط (غير مكتمل - القياسي 17)
}
