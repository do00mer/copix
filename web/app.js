'use strict';

/* Sentinel AI v3 — bilingual (ar RTL / en LTR) dashboard, vanilla JS, no external dependencies. */

const view = document.getElementById('view');
const toastEl = document.getElementById('toast');
const state = {
  timers: [],
  stream: null,
  scan: null,
  token: 0,
  lang: localStorage.getItem('sentinel-lang') === 'en' ? 'en' : 'ar',
  mode: localStorage.getItem('sentinel-mode') === 'technical' ? 'technical' : 'simple',
};

/* ------------------------------------------------------------------ i18n */
const STR = {
  ar: {
    brand_sub: 'v3.0 · تقييم أمني قائم على الأدلة',
    nav_dashboard: 'لوحة التحكم', nav_new: 'تقييم جديد', nav_scans: 'التقييمات',
    nav_intel: 'استخبارات CVE', nav_help: 'الدليل والقيود',
    safety_dot: '● فحوصات آمنة · GET فقط · بدون استغلال',
    version_tag: 'Sentinel AI v3.0 — محلي بالكامل',
    lang_btn: 'English', mode_simple: 'عرض مبسّط', mode_technical: 'عرض تقني',
    connected: '● متصل', disconnected: '● غير متصل',
    new_btn: 'تقييم جديد',
    loading: 'جارٍ التحميل…', loading_stats: 'جارٍ تحميل الإحصاءات…',
    loading_scan: 'جارٍ تحميل التقييم…', loading_intel: 'جارٍ تحميل قاعدة الاستخبارات المحلية…',
    error_title: 'تعذّر تنفيذ العملية:', back_dashboard: 'العودة إلى لوحة التحكم',
    no_data: 'لا توجد بيانات.', records_count: '{n} سجل',
    dash_title: 'لوحة التحكم', dash_sub: 'نظرة عامة على التقييمات الأمنية',
    dash_banner: 'استخدام مصرّح به فقط.',
    dash_banner_body: 'لا تشغّل تقييماً إلا على أنظمة تملكها أو لديك تفويض كتابي صريح باختبارها. كل الفحوصات غير تدميرية، ولا يتم إرسال أي بيانات أو تعديل أي إعداد.',
    stat_total: 'إجمالي التقييمات', stat_total_sub: 'كل الملفات المسجلة',
    stat_completed: 'مكتملة', stat_completed_sub: 'انتهت جميع مراحلها',
    stat_active: 'نشطة', stat_active_sub: 'قيد الانتظار أو التنفيذ',
    stat_critical: 'نتائج حرجة', stat_critical_sub: 'عبر جميع التقييمات',
    stat_high: 'نتائج عالية', stat_high_sub: 'تتطلب مراجعة عاجلة',
    sev_dist: 'توزيع الخطورة', total_findings: 'إجمالي النتائج: {n}',
    start_new: 'بدء تقييم جديد', view_scans: 'عرض التقييمات',
    recent_title: 'أحدث التقييمات', recent_sub: 'آخر 8 عمليات',
    no_assessments: 'لا توجد تقييمات بعد. ابدأ أول تقييم من زر «تقييم جديد».',
    th_id: 'المعرّف', th_target: 'الهدف', th_profile: 'الملف', th_status: 'الحالة',
    th_progress: 'التقدم', th_date: 'التاريخ',
    feature_engine: 'محرك متعدد المراحل',
    feature_engine_body: 'Recon → Surface → Detection → Verification → Correlation → Risk → AI. كل مرحلة تُنشر أحداثها مباشرة في صفحة التقييم.',
    feature_scope: 'إدارة نطاق صارمة',
    feature_scope_body: 'سماح مضبوط للنطاقات والمسارات والمنافذ، التحقق من DNS وتثبيت الاتصال ضد DNS rebinding، وعدم تتبّع التحويلات خارج النطاق.',
    feature_evidence: 'أدلة لا تخمين',
    feature_evidence_body: 'كل نتيجة تحمل دليلاً وطريقة كشف ودرجة ثقة منفصلة عن الخطورة. الفرضيات منفصلة عن النتائج المؤكدة، و«تعذّر التحقق» حالة ظاهرة.',
    new_title: 'تقييم أمني جديد', new_sub: 'أدخل الهدف، أكّد التفويض، واضبط النطاق',
    auth_banner: 'تفويض صريح مطلوب.',
    auth_banner_body: 'استخدم هذه المنصة فقط على المواقع التي تملكها أو لديك إذن موثّق باختبارها. الفحص لا يجرب استغلالاً ولا يعدّل بيانات، لكنه يُرسل طلبات HTTP إلى الهدف.',
    target_section: 'الهدف والتفويض', target_label: 'عنوان الموقع المستهدف',
    target_hint: 'يجب أن يكون اسم نطاق (DNS hostname). عناوين IP المباشرة غير مدعومة.',
    authorized_by_label: 'جهة التفويض',
    authorized_by_ph: 'اسمك أو اسم الجهة المالكة / رقم التذكرة',
    program_label: 'اسم البرنامج / الجهة (اختياري)',
    policy_label: 'رابط سياسة الاختبار (اختياري)',
    auth_check: 'أؤكد أنني مالك هذا النظام أو لديّ تفويض صريح وموثّق لاختباره أمنياً، وأن الاختبار سيبقى داخل النطاق المحدد.',
    profile_section: 'ملف الفحص', profile_label: 'مستوى الفحص',
    profile_passive: 'Passive — طلبات قليلة جداً، دون فحوصات نشطة',
    profile_standard: 'Standard — زحف محدود وفحوصات آمنة (موصى به)',
    profile_deep: 'Deep — تغطية أوسع وطلبات أكثر',
    hint_passive: 'المرحلة السلبية: طلب الصفحة الجذرية و robots/sitemap فقط، دون أي فحوصات نشطة.',
    hint_standard: 'حتى 25 صفحة، فحوصات انعكاس وأخطاء محدودة، وفحص مسارات حساسة شائعة.',
    hint_deep: 'حتى 60 صفحة ومعاملات ومسارات أكثر، مع ميزانية طلبات أكبر.',
    timeout_label: 'مهلة كل طلب (ثوانٍ)',
    scope_section: 'نطاق الاختبار', hosts_label: 'النطاقات المسموحة',
    hosts_hint: 'سطر لكل نطاق. يُقبل النطاق الفرعي عبر *.example.com فقط. إن تُركت فارغة يُستخدم نطاق الهدف.',
    paths_label: 'المسارات المسموحة (بادئات)',
    paths_hint: 'مثال: /app يقصر الفحص على ذلك المسار.',
    denied_label: 'مسارات ممنوعة',
    denied_hint: 'لن تُطلب هذه المسارات أبداً. المنع يتقدّم على السماح.',
    ipranges_label: 'نطاقات IP مسموحة (اختياري)',
    ipranges_hint: 'إن حُددت، يجب أن تقع كل عناوين DNS الناتجة داخلها.',
    private_mode: 'وضع المختبر المحلي:',
    private_mode_body: 'السماح بعناوين loopback/private (مثل localhost أو 10.x). استخدمه فقط لبيئات تدريب محلية تملكها مثل Juice Shop أو DVWA.',
    advanced_summary: 'إعدادات متقدمة للسرعة والميزانية',
    rps_label: 'طلبات في الثانية', maxreq_label: 'الحد الأقصى للطلبات',
    preview_btn: 'فحص النطاق و DNS',
    preview_note: 'يعرض هذا الخيار النطاق المطبّق وعناوين DNS دون بدء الفحص.',
    checking: 'جارٍ التحقق…', applied_scope: 'النطاق المطبّق',
    dns_unresolved: 'لم يُحل بعد',
    start_btn: 'بدء التقييم الأمني', cancel_btn: 'إلغاء',
    audit_note: 'تُسجَّل كل العمليات في سجل تدقيق قابل للاستعراض.',
    need_auth: 'يجب تأكيد التفويض قبل البدء.', need_target: 'أدخل عنوان الموقع.',
    need_authorizer: 'أدخل جهة التفويض.', creating: 'جارٍ إنشاء التقييم…',
    started_toast: 'تم بدء التقييم — يمكنك متابعة المراحل مباشرة.',
    scans_title: 'التقييمات', scans_sub: 'كل عمليات الفحص المسجلة', scans_log: 'سجل التقييمات',
    scan_title: 'تفاصيل التقييم', scan_of: 'تقييم {id}',
    authorized_chip: 'تفويض: {name}', phase_text: 'المرحلة: {phase} — {pct}%',
    cancel_scan: 'إلغاء التقييم', open_html: 'فتح تقرير HTML',
    cancel_sent: 'تم إرسال طلب الإلغاء.',
    tab_overview: 'نظرة عامة', tab_findings: 'النتائج', tab_surface: 'سطح الهجوم',
    tab_analysis: 'تحليل AI', tab_logs: 'السجل الحي', tab_report: 'التقرير والتدقيق',
    tab_remediation: 'خطة الإصلاح', tab_compare: 'مقارنة إعادة الفحص',
    grade_title: 'درجة التقييم', grade_sub: 'ملخص إرشادي وليس شهادة أمان',
    grading_pending: 'قيد التجميع',
    coverage_title: 'التغطية والنطاق', cov_pages: 'صفحات', cov_forms: 'نماذج',
    cov_params: 'معاملات', cov_requests: 'طلبات', cov_blocked: 'محجوبة', cov_elapsed: 'المدة',
    scope_label: 'النطاق:', no_tech: 'لم يتم التعرف على تقنيات.',
    chains_title: 'سلاسل الهجوم المحتملة',
    chains_empty: 'لم يتم العثور على ترابط يستدعي تكوين سلسلة. هذا لا يعني غياب المشكلات.',
    hypothetical: 'افتراضية',
    limitations_title: 'القيود', no_limitations: 'لا توجد قيود مسجلة بعد.',
    findings_title: 'النتائج', filter_sev: 'الخطورة', filter_status: 'الحالة',
    filter_conf: 'الثقة', filter_search: 'بحث', filter_all: 'الكل',
    search_ph: 'عنوان، URL، CVE…',
    findings_count: '{shown} من {total} نتيجة',
    findings_empty: 'لا توجد نتائج مطابقة للفلاتر. جرّب توسيع البحث.',
    simple_hint: 'أنت في العرض المبسّط: شرح بلغة واضحة وخطوات عملية. فعّل «عرض تقني» لرؤية الأدلة وسجل التحقق ودرجة الثقة.',
    conf_prefix: 'ثقة: {v}',
    what_happened: 'ماذا يعني هذا؟', what_to_do: 'ماذا أفعل؟',
    f_category: 'الفئة', f_cvss: 'CVSS', f_cwe: 'CWE', f_cve: 'CVE', f_owasp: 'OWASP',
    f_param: 'Param', f_method: 'الطريقة', f_detection: 'طبقة الكشف',
    f_conf_score: 'درجة الثقة', f_exploit: 'قابلية الاستغلال',
    f_description: 'الوصف', f_impact: 'التأثير المحتمل', f_validation: 'التحقق',
    f_state_reason: 'سبب الحالة', f_history: 'سجل التحقق', f_breakdown: 'تفصيل درجة الثقة',
    f_coverage_note: 'ملاحظة التغطية', f_evidence: 'الدليل التقني', f_remediation: 'التوصية',
    surface_pages: 'الصفحات التي تم زحفها', surface_forms: 'النماذج',
    surface_params: 'المعاملات', surface_endpoints: 'نقاط النهاية المرصودة',
    surface_tech: 'التقنيات', surface_js: 'ملفات JS التي تم تحميلها',
    surface_external: 'نطاقات خارجية (لم تُطلب)',
    th_url: 'URL', th_depth: 'العمق', th_action: 'الإجراء', th_login: 'دخول',
    th_csrf: 'CSRF ظاهر', th_name: 'الاسم', th_page: 'الصفحة', th_example: 'مثال',
    th_source: 'المصدر', th_tech: 'التقنية', th_version: 'الإصدار', th_cat: 'الفئة',
    th_file: 'الملف', th_host: 'النطاق',
    stat_edges: 'علاقات الرسم', login_badge: 'تسجيل دخول',
    csrf_present: 'موجود', csrf_absent: 'غير ظاهر',
    ai_pending: 'لم يكتمل تحليل AI بعد. تابع السجل الحي.',
    ai_title: 'تحليل الذكاء الاصطناعي', ai_mode: 'الوضع: {mode}',
    ai_after: 'بعد التحقق: {c} مؤكد / {s} محتمل', ai_no_text: 'لا يوجد نص تحليلي.',
    ai_hypotheses: 'فرضيات قابلة للتحقق', ai_no_hypotheses: 'لا توجد فرضيات غير محققة.',
    ai_basis: 'الأساس: {basis} · الفحص الآمن المقترح: {test}',
    ai_contradictions: 'تناقضات وحدود الأدلة', ai_no_contradictions: 'لا توجد تناقضات مرصودة.',
    ai_fp: 'مرشحات الإيجابيات الخاطئة', ai_no_fp: 'لا توجد مرشحات محددة.',
    ai_outcomes: 'نتائج التحقق الآمن', ai_no_outcomes: 'لا توجد نتائج تحقق مسجلة.',
    th_finding: 'النتيجة', th_reason: 'السبب',
    logs_title: 'السجل الحي', logs_count: '{n} حدث', logs_live: ' — يتحدّث تلقائياً',
    logs_empty: 'لا توجد أحداث بعد.',
    report_title: 'تنزيل التقارير',
    report_note: 'تقارير احترافية قابلة للمشاركة مع الجهة المالكة. تقرير PDF باللغة الإنجليزية لتوافق الخطوط المضمّنة.',
    view_html: 'عرض HTML',
    audit_title: 'سجل التدقيق',
    audit_note2: 'يسجّل النظام كل الطلبات والقرارات الأمنية. النطاق الكامل متاح في تقرير JSON.',
    th_time: 'الوقت', th_action2: 'الإجراء', th_actor: 'الجهة', th_detail: 'التفاصيل',
    completed_toast: 'اكتمل التقييم — النتائج جاهزة.', failed_toast: 'فشل التقييم: {err}',
    remediation_title: 'خطة الإصلاح المقترحة',
    remediation_sub: 'إرشادات فقط — Sentinel لا يعدّل الهدف أبداً. طبّق الإصلاحات في بيئتك ثم أعد التقييم للتحقق.',
    remediation_note: 'إرشادات فقط. لا يعدّل Sentinel الهدف أبداً. طبّق الإصلاحات في بيئتك الخاصة ثم أعد تشغيل تقييم للتحقق من النتيجة.',
    remediation_empty: 'لا توجد نتائج تستدعي خطة إصلاح (لا نتائج مؤكدة أو محتملة أو غير حاسمة).',
    rem_material: 'نتائج تستدعي المعالجة: {n}',
    rem_root_cause: 'السبب الجذري', rem_fix: 'خطوات الإصلاح', rem_config: 'مثال إعداد',
    rem_verify: 'كيف تتحقق من الإصلاح', rem_refs: 'مراجع رسمية',
    rem_priority: 'الأولوية: {v}', rem_findings: 'النتائج: {ids}',
    rem_focus: 'التركيز', rem_first_step: 'الخطوة الأولى',
    compare_title: 'مقارنة إعادة الفحص',
    compare_sub: 'قارن هذا التقييم بتقييم أقدم لنفس النطاق. الاختفاء وحده ليس إثبات إصلاح.',
    compare_base_label: 'التقييم الأساسي (الأقدم)',
    compare_run: 'تنفيذ المقارنة', compare_none: 'لا يوجد تقييم آخر لنفس النطاق يمكن مقارنته.',
    compare_running: 'جارٍ المقارنة…',
    compare_profile: 'ملف إعادة الفحص: {profile} · فحوصات نشطة: {active}',
    active_yes: 'نعم', active_no: 'لا',
    bucket_new: 'جديدة', bucket_persistent: 'مستمرة', bucket_severity_changed: 'تغيّر الخطورة',
    bucket_confidence_changed: 'تغيّر الثقة', bucket_resolved_verified: 'إصلاح متحقق',
    bucket_not_observed: 'غير مرصودة',
    th_bucket: 'التصنيف', th_explanation: 'الشرح',
    compare_statement: '«إصلاح متحقق» يعني أن التقييم الجديد أعاد اختبار النقطة المتأثرة بفحوص نشطة وتحققت معايير النفي للفئة. «غير مرصودة» تعني أن النتيجة غابت لكن التغطية لا تثبت إصلاحاً. الاختفاء وحده لا يُعامَل أبداً كإثبات إصلاح.',
    cmp_severity_changed: 'أعيد كشف النتيجة نفسها؛ تغيّرت الخطورة من {from} إلى {to}.',
    cmp_confidence_changed: 'أعيد كشف النتيجة نفسها؛ تغيّرت الثقة من {from} إلى {to}.',
    cmp_persistent: 'أعيد كشف النتيجة نفسها دون تغيّر في الخطورة أو الثقة.',
    cmp_info_absent: 'ملاحظة معلوماتية غير موجودة في الفحص الجديد؛ لا يُقدَّم أي ادعاء إصلاح.',
    cmp_related_material: 'لم تُكشف هذه النتيجة بالضبط، لكن نتيجة مؤثرة من الفئة نفسها ما زالت موجودة في {path} ({id})؛ المشكلة غير محلولة.',
    cmp_passive_profile: 'استخدم التقييم الجديد ملفاً سلبياً (بدون فحوص نشطة)؛ الغياب لا يتحقق من الإصلاح.',
    cmp_uncovered_path: 'لم يعد التقييم الجديد اختبار {path} (خارج تغطية الزحف)؛ الغياب لا يتحقق من الإصلاح.',
    cmp_resolved_verified: 'أعاد التقييم الجديد اختبار {path} بفحوص نشطة ولم تبقَ نتيجة مؤثرة من فئة «{category}» هناك؛ تحققت معايير النفي.',
    cmp_new: 'غير موجودة في التقييم الأساسي (نتيجة جديدة أو سطح مُغطّى حديثاً).',
    intel_title: 'استخبارات CVE',
    intel_sub: 'مطابقة مصدر معلومات موثوقة — مؤشرات لا إثبات استغلال',
    intel_banner: 'تُطابق النسخ المرصودة علناً مع قاعدة محلية من مصادر NVD و CISA KEV و GHSA (آخر تحديث: {updated}). المطابقة تُنتج حالة «محتمل» فقط ولا تعني أن الهدف قابل للاستغلال. يمكن تمكين استعلام NVD الحي عبر SENTINEL_NVD_ONLINE=true.',
    intel_stale: 'قاعدة الاستخبارات قديمة ({days} يوماً منذ آخر تحديث). قد تفوتك ثغرات حديثة — حدّث intel/cve_db.json.',
    intel_kev_note: 'علامة KEV تعني أن الثغرة مدرجة في كتالوج CISA للثغرات المستغلة فعلياً (Known Exploited Vulnerabilities).',
    cve_search_title: 'بحث عن CVE', cve_search_btn: 'بحث', cve_need: 'أدخل معرّف CVE.',
    searching: 'جارٍ البحث…', local_db: 'القاعدة المحلية',
    th_product: 'المنتج', th_published: 'النشر', th_fixed: 'الإصدار الآمن', th_kev: 'KEV',
    intel_local_tag: ' (محلي)', fixed_line: 'الإصدار الآمن: {v}',
    help_title: 'الدليل والقيود', help_sub: 'كيف يعمل Sentinel وما لا يفعله',
    help_rules: 'قواعد الاستخدام', help_how: 'كيف يعمل', help_limits: 'القيود المعروفة',
    help_windows: 'التشغيل على Windows', help_from_folder: 'من مجلد المشروع:',
    help_windows_note: 'النظام يخزّن البيانات محلياً في مجلد data/ ويستمع على 127.0.0.1 فقط افتراضياً.',
    rules: [
      'التقييم مسموح فقط على الأنظمة التي تملكها أو لديك تفويض صريح باختبارها.',
      'حدّد نطاقاً ضيقاً (Hosts/Paths/Ports) ولا توسّعه أثناء الفحص.',
      'المنصة لا تستغل الثغرات، لا تجرب كلمات مرور، لا ترسل نماذج، لا تعدّل بيانات.',
      'أوقف الفحص فوراً إذا لاحظت تأثيراً على استقرار الخدمة.',
    ],
    how: [
      '<b>Recon:</b> ترويسات، TLS، DNS، robots/sitemap، بصمة تقنيات.',
      '<b>Surface:</b> زحف محدود داخل النطاق ونماذج ومعاملات ونقاط نهاية من JS.',
      '<b>Detection:</b> وحدات مستقلة للإعدادات، الكوكيز، CORS، الملفات المكشوفة، CMS، المصادقة، ومؤشرات الحقن.',
      '<b>Verification:</b> إعادة تحقق مستقلة بطلبات جديدة وعلامات عشوائية — لا إعادة تشغيل للكاشف.',
      '<b>Correlation:</b> ربط المؤشرات في سلاسل محتملة دون إعلان إثبات.',
      '<b>Risk:</b> فصل الخطورة عن الثقة عن حالة التحقق عن قابلية الاستغلال.',
      '<b>AI:</b> تحليل حتمي دائماً، ونموذج Ollama محلي اختياري — لا يملك صلاحية ترقية الحالات.',
    ],
    limits: [
      'لا يوجد فحص مصادق عليه (لا حسابات اختبار ولا تسجيل دخول).',
      'لا إرسال POST أو نماذج؛ لذلك لا تُغطّى ثغرات النماذج النشطة.',
      'لا فحص منافذ، لا تكسير كلمات مرور، لا DDoS، لا استغلال.',
      'تغطية الزحف محدودة بالميزانية وrobots.txt.',
      'مطابقة CVE مبنية على إصدارات عامة وقد لا تعكس النسخة الفعلية.',
      'تقرير PDF بالإنجليزية لأن الخطوط العربية غير مضمّنة في هذه النسخة.',
      'غياب النتائج لا يعني أن الهدف آمن.',
    ],
  },
  en: {
    brand_sub: 'v3.0 · Evidence-driven security assessment',
    nav_dashboard: 'Dashboard', nav_new: 'New assessment', nav_scans: 'Assessments',
    nav_intel: 'CVE intelligence', nav_help: 'Guide & limits',
    safety_dot: '● Safe checks · GET only · no exploitation',
    version_tag: 'Sentinel AI v3.0 — fully local',
    lang_btn: 'عربي', mode_simple: 'Simple view', mode_technical: 'Technical view',
    connected: '● Connected', disconnected: '● Offline',
    new_btn: 'New assessment',
    loading: 'Loading…', loading_stats: 'Loading statistics…',
    loading_scan: 'Loading assessment…', loading_intel: 'Loading local intelligence database…',
    error_title: 'Operation failed:', back_dashboard: 'Back to dashboard',
    no_data: 'No data.', records_count: '{n} records',
    dash_title: 'Dashboard', dash_sub: 'Overview of security assessments',
    dash_banner: 'Authorized use only.',
    dash_banner_body: 'Only assess systems you own or have explicit written authorization to test. All checks are non-destructive; no data is submitted and no settings are changed.',
    stat_total: 'Total assessments', stat_total_sub: 'All recorded runs',
    stat_completed: 'Completed', stat_completed_sub: 'All stages finished',
    stat_active: 'Active', stat_active_sub: 'Queued or running',
    stat_critical: 'Critical findings', stat_critical_sub: 'Across all assessments',
    stat_high: 'High findings', stat_high_sub: 'Need urgent review',
    sev_dist: 'Severity distribution', total_findings: 'Total findings: {n}',
    start_new: 'Start new assessment', view_scans: 'View assessments',
    recent_title: 'Recent assessments', recent_sub: 'Last 8 runs',
    no_assessments: 'No assessments yet. Start your first one from "New assessment".',
    th_id: 'ID', th_target: 'Target', th_profile: 'Profile', th_status: 'Status',
    th_progress: 'Progress', th_date: 'Date',
    feature_engine: 'Multi-stage engine',
    feature_engine_body: 'Recon → Surface → Detection → Verification → Correlation → Risk → AI. Every stage streams events live to the assessment page.',
    feature_scope: 'Strict scope control',
    feature_scope_body: 'Explicit host/path/port allowlists, DNS validation and connection pinning against DNS rebinding, and no out-of-scope redirects.',
    feature_evidence: 'Evidence, not guesses',
    feature_evidence_body: 'Every finding carries evidence, a detection method, and a confidence score separate from severity. Hypotheses are separated from confirmed findings, and "unable to verify" is a visible state.',
    new_title: 'New security assessment', new_sub: 'Enter the target, confirm authorization, set the scope',
    auth_banner: 'Explicit authorization required.',
    auth_banner_body: 'Use this platform only on sites you own or have documented permission to test. The scan never exploits or modifies data, but it does send HTTP requests to the target.',
    target_section: 'Target & authorization', target_label: 'Target website URL',
    target_hint: 'Must be a DNS hostname. Direct IP addresses are not supported.',
    authorized_by_label: 'Authorized by',
    authorized_by_ph: 'Your name, owner organization, or ticket number',
    program_label: 'Program / organization name (optional)',
    policy_label: 'Testing policy URL (optional)',
    auth_check: 'I confirm that I own this system or hold explicit documented authorization to test it, and that testing will stay within the defined scope.',
    profile_section: 'Scan profile', profile_label: 'Scan level',
    profile_passive: 'Passive — very few requests, no active probes',
    profile_standard: 'Standard — bounded crawl and safe checks (recommended)',
    profile_deep: 'Deep — wider coverage, more requests',
    hint_passive: 'Passive stage: root page plus robots/sitemap only, no active checks.',
    hint_standard: 'Up to 25 pages, limited reflection/error checks, common sensitive-path probes.',
    hint_deep: 'Up to 60 pages with more parameters and paths, larger request budget.',
    timeout_label: 'Per-request timeout (seconds)',
    scope_section: 'Test scope', hosts_label: 'Allowed hosts',
    hosts_hint: 'One host per line. Subdomains accepted only via *.example.com. Empty means the target host.',
    paths_label: 'Allowed paths (prefixes)',
    paths_hint: 'Example: /app restricts scanning to that path.',
    denied_label: 'Denied paths',
    denied_hint: 'These paths are never requested. Deny overrides allow.',
    ipranges_label: 'Allowed IP ranges (optional)',
    ipranges_hint: 'If set, every resolved DNS address must fall inside them.',
    private_mode: 'Local lab mode:',
    private_mode_body: 'Allow loopback/private addresses (localhost, 10.x). Use only for local training environments you own, such as Juice Shop or DVWA.',
    advanced_summary: 'Advanced rate & budget settings',
    rps_label: 'Requests per second', maxreq_label: 'Maximum requests',
    preview_btn: 'Check scope & DNS',
    preview_note: 'Shows the applied scope and DNS addresses without starting a scan.',
    checking: 'Checking…', applied_scope: 'Applied scope',
    dns_unresolved: 'not resolved yet',
    start_btn: 'Start security assessment', cancel_btn: 'Cancel',
    audit_note: 'Every operation is recorded in a reviewable audit log.',
    need_auth: 'You must confirm authorization before starting.',
    need_target: 'Enter the website URL.', need_authorizer: 'Enter the authorizing party.',
    creating: 'Creating assessment…',
    started_toast: 'Assessment started — follow the stages live.',
    scans_title: 'Assessments', scans_sub: 'All recorded scan runs', scans_log: 'Assessment log',
    scan_title: 'Assessment details', scan_of: 'Assessment {id}',
    authorized_chip: 'Authorized by: {name}', phase_text: 'Stage: {phase} — {pct}%',
    cancel_scan: 'Cancel assessment', open_html: 'Open HTML report',
    cancel_sent: 'Cancellation request sent.',
    tab_overview: 'Overview', tab_findings: 'Findings', tab_surface: 'Attack surface',
    tab_analysis: 'AI analysis', tab_logs: 'Live log', tab_report: 'Report & audit',
    tab_remediation: 'Remediation plan', tab_compare: 'Rescan comparison',
    grade_title: 'Assessment score', grade_sub: 'An indicative summary, not a security certificate',
    grading_pending: 'being computed',
    coverage_title: 'Coverage & scope', cov_pages: 'Pages', cov_forms: 'Forms',
    cov_params: 'Parameters', cov_requests: 'Requests', cov_blocked: 'Blocked', cov_elapsed: 'Elapsed',
    scope_label: 'Scope:', no_tech: 'No technologies identified.',
    chains_title: 'Potential attack chains',
    chains_empty: 'No correlation strong enough to form a chain. This does not mean the absence of issues.',
    hypothetical: 'hypothetical',
    limitations_title: 'Limitations', no_limitations: 'No limitations recorded yet.',
    findings_title: 'Findings', filter_sev: 'Severity', filter_status: 'State',
    filter_conf: 'Confidence', filter_search: 'Search', filter_all: 'All',
    search_ph: 'title, URL, CVE…',
    findings_count: '{shown} of {total} findings',
    findings_empty: 'No findings match the filters. Try widening the search.',
    simple_hint: 'You are in Simple view: plain-language explanations and practical steps. Switch to "Technical view" for evidence, verification history, and confidence scoring.',
    conf_prefix: 'confidence: {v}',
    what_happened: 'What does this mean?', what_to_do: 'What should I do?',
    f_category: 'Category', f_cvss: 'CVSS', f_cwe: 'CWE', f_cve: 'CVE', f_owasp: 'OWASP',
    f_param: 'Param', f_method: 'Method', f_detection: 'Detection layer',
    f_conf_score: 'Confidence score', f_exploit: 'Exploitability',
    f_description: 'Description', f_impact: 'Potential impact', f_validation: 'Verification',
    f_state_reason: 'State reason', f_history: 'Verification history', f_breakdown: 'Confidence breakdown',
    f_coverage_note: 'Coverage note', f_evidence: 'Technical evidence', f_remediation: 'Recommendation',
    surface_pages: 'Crawled pages', surface_forms: 'Forms',
    surface_params: 'Parameters', surface_endpoints: 'Observed endpoints',
    surface_tech: 'Technologies', surface_js: 'Loaded JS files',
    surface_external: 'External hosts (not requested)',
    th_url: 'URL', th_depth: 'Depth', th_action: 'Action', th_login: 'Login',
    th_csrf: 'CSRF visible', th_name: 'Name', th_page: 'Page', th_example: 'Example',
    th_source: 'Source', th_tech: 'Technology', th_version: 'Version', th_cat: 'Category',
    th_file: 'File', th_host: 'Host',
    stat_edges: 'Graph edges', login_badge: 'login',
    csrf_present: 'present', csrf_absent: 'not visible',
    ai_pending: 'AI analysis has not completed yet. Follow the live log.',
    ai_title: 'AI analysis', ai_mode: 'Mode: {mode}',
    ai_after: 'After verification: {c} confirmed / {s} suspected', ai_no_text: 'No analysis text.',
    ai_hypotheses: 'Testable hypotheses', ai_no_hypotheses: 'No open hypotheses.',
    ai_basis: 'Basis: {basis} · suggested safe test: {test}',
    ai_contradictions: 'Contradictions & evidence limits', ai_no_contradictions: 'No contradictions observed.',
    ai_fp: 'False-positive candidates', ai_no_fp: 'No specific candidates.',
    ai_outcomes: 'Safe validation outcomes', ai_no_outcomes: 'No validation outcomes recorded.',
    th_finding: 'Finding', th_reason: 'Reason',
    logs_title: 'Live log', logs_count: '{n} events', logs_live: ' — updating automatically',
    logs_empty: 'No events yet.',
    report_title: 'Download reports',
    report_note: 'Professional reports shareable with the site owner. The PDF report is in English for embedded-font compatibility.',
    view_html: 'View HTML',
    audit_title: 'Audit log',
    audit_note2: 'The system records every request and security decision. The full log is available in the JSON report.',
    th_time: 'Time', th_action2: 'Action', th_actor: 'Actor', th_detail: 'Detail',
    completed_toast: 'Assessment completed — findings are ready.', failed_toast: 'Assessment failed: {err}',
    remediation_title: 'Suggested remediation plan',
    remediation_sub: 'Guidance only — Sentinel never modifies the target. Apply fixes in your own environment, then re-assess to verify.',
    remediation_note: 'Guidance only. Sentinel never modifies the target. Apply fixes in your own environment, then re-run an assessment to check the result.',
    remediation_empty: 'No findings require a remediation plan (no confirmed, suspected, or inconclusive findings).',
    rem_material: 'Findings needing action: {n}',
    rem_root_cause: 'Root cause', rem_fix: 'Fix steps', rem_config: 'Configuration example',
    rem_verify: 'How to verify the fix', rem_refs: 'Official references',
    rem_priority: 'Priority: {v}', rem_findings: 'Findings: {ids}',
    rem_focus: 'Focus', rem_first_step: 'First step',
    compare_title: 'Rescan comparison',
    compare_sub: 'Compare this assessment with an older one for the same host. Disappearance alone is never proof of a fix.',
    compare_base_label: 'Baseline assessment (older)',
    compare_run: 'Run comparison', compare_none: 'No other assessment for this host is available to compare.',
    compare_running: 'Comparing…',
    compare_profile: 'Rescan profile: {profile} · active probes: {active}',
    active_yes: 'yes', active_no: 'no',
    bucket_new: 'New', bucket_persistent: 'Persistent', bucket_severity_changed: 'Severity changed',
    bucket_confidence_changed: 'Confidence changed', bucket_resolved_verified: 'Resolved (verified)',
    bucket_not_observed: 'Not observed',
    th_bucket: 'Bucket', th_explanation: 'Explanation',
    intel_title: 'CVE intelligence',
    intel_sub: 'Trusted-source matching — indicators, not proof of exploitability',
    intel_banner: 'Publicly observed versions are matched against a local database from NVD, CISA KEV, and GHSA sources (last updated: {updated}). A match only produces a "suspected" state and does not mean the target is exploitable. Live NVD lookups can be enabled via SENTINEL_NVD_ONLINE=true.',
    intel_stale: 'The intelligence database is stale ({days} days since the last update). Recent vulnerabilities may be missed — refresh intel/cve_db.json.',
    intel_kev_note: 'The KEV flag means the vulnerability is listed in the CISA Known Exploited Vulnerabilities catalog.',
    cve_search_title: 'CVE lookup', cve_search_btn: 'Search', cve_need: 'Enter a CVE ID.',
    searching: 'Searching…', local_db: 'Local database',
    th_product: 'Product', th_published: 'Published', th_fixed: 'Fixed version', th_kev: 'KEV',
    intel_local_tag: ' (local)', fixed_line: 'Fixed version: {v}',
    help_title: 'Guide & limits', help_sub: 'How Sentinel works and what it does not do',
    help_rules: 'Usage rules', help_how: 'How it works', help_limits: 'Known limitations',
    help_windows: 'Running on Windows', help_from_folder: 'From the project folder:',
    help_windows_note: 'Data is stored locally in the data/ folder and the server listens on 127.0.0.1 only by default.',
    rules: [
      'Assessment is allowed only on systems you own or have explicit authorization to test.',
      'Define a narrow scope (Hosts/Paths/Ports) and do not widen it during a scan.',
      'The platform never exploits vulnerabilities, tries passwords, submits forms, or modifies data.',
      'Stop the scan immediately if you notice any impact on service stability.',
    ],
    how: [
      '<b>Recon:</b> headers, TLS, DNS, robots/sitemap, technology fingerprinting.',
      '<b>Surface:</b> bounded in-scope crawl; forms, parameters, and endpoints from JS.',
      '<b>Detection:</b> independent modules for configuration, cookies, CORS, exposed files, CMS, authentication, and injection indicators.',
      '<b>Verification:</b> independent re-checks with fresh requests and random markers — never a detector replay.',
      '<b>Correlation:</b> links indicators into potential chains without claiming proof.',
      '<b>Risk:</b> severity, confidence, verification state, and exploitability are kept separate.',
      '<b>AI:</b> deterministic analysis always; optional local Ollama model — it can never upgrade states.',
    ],
    limits: [
      'No authenticated scanning (no test accounts, no login).',
      'No POST or form submission; active form vulnerabilities are not covered.',
      'No port scanning, password cracking, DDoS, or exploitation.',
      'Crawl coverage is bounded by the budget and robots.txt.',
      'CVE matching relies on publicly exposed versions and may not reflect the actual build.',
      'The PDF report is in English because Arabic fonts are not embedded in this release.',
      'Absence of findings does not mean the target is secure.',
    ],
  },
};

const LABELS = {
  ar: {
    sev: { critical: 'حرجة', high: 'عالية', medium: 'متوسطة', low: 'منخفضة', info: 'معلوماتية' },
    status: {
      confirmed: 'مؤكد', suspected: 'محتمل', informational: 'معلوماتي',
      inconclusive: 'غير حاسم', unable_to_verify: 'تعذّر التحقق', rejected: 'مرفوض',
    },
    scan: {
      queued: 'في الانتظار', running: 'قيد التنفيذ', completed: 'مكتمل', failed: 'فشل',
      cancelled: 'ملغى', partial: 'جزئي', interrupted: 'متوقف',
    },
    cat: {
      configuration: 'إعدادات', injection: 'حقن', authentication: 'مصادقة',
      access_control: 'صلاحيات', api: 'API', cms: 'CMS', tls: 'TLS',
      information_disclosure: 'تسريب معلومات',
    },
    conf: { high: 'عالية', medium: 'متوسطة', low: 'منخفضة' },
    exploit: {
      not_assessed: 'لم تُقيّم', demonstrated: 'مُثبتة', likely: 'مرجّحة',
      conditional: 'مشروطة', unlikely: 'مستبعدة',
    },
  },
  en: {
    sev: { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' },
    status: {
      confirmed: 'Confirmed', suspected: 'Suspected', informational: 'Informational',
      inconclusive: 'Inconclusive', unable_to_verify: 'Unable to verify', rejected: 'Rejected',
    },
    scan: {
      queued: 'Queued', running: 'Running', completed: 'Completed', failed: 'Failed',
      cancelled: 'Cancelled', partial: 'Partial', interrupted: 'Interrupted',
    },
    cat: {
      configuration: 'Configuration', injection: 'Injection', authentication: 'Authentication',
      access_control: 'Access control', api: 'API', cms: 'CMS', tls: 'TLS',
      information_disclosure: 'Information disclosure',
    },
    conf: { high: 'High', medium: 'Medium', low: 'Low' },
    exploit: {
      not_assessed: 'Not assessed', demonstrated: 'Demonstrated', likely: 'Likely',
      conditional: 'Conditional', unlikely: 'Unlikely',
    },
  },
};

const SEV_COLOR = {
  critical: 'var(--danger)', high: '#f97316', medium: '#eab308', low: '#3b82f6', info: '#64748b',
};
const BUCKET_CLASS = {
  new: 'high', persistent: 'medium', severity_changed: 'phase',
  confidence_changed: 'info', resolved_verified: 'confirmed', not_observed: 'unable_to_verify',
};
const TERMINAL = ['completed', 'failed', 'cancelled', 'partial', 'interrupted'];

function t(key, vars) {
  let text = (STR[state.lang] && STR[state.lang][key] !== undefined) ? STR[state.lang][key] : STR.ar[key];
  if (text === undefined) return key;
  if (vars && typeof text === 'string') {
    for (const name of Object.keys(vars)) text = text.split('{' + name + '}').join(String(vars[name]));
  }
  return text;
}

function L(kind, key) {
  const table = LABELS[state.lang][kind] || {};
  return table[key] || (LABELS.ar[kind] || {})[key] || key;
}

/* ----------------------------------------------------------------- utils */
function esc(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function inlineMd(text) {
  return esc(text)
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/`([^`]+)`/g, '<code>$1</code>');
}

function md(text) {
  if (!text) return '';
  const lines = String(text).split(/\r?\n/);
  const out = [];
  let inList = false;
  const closeList = () => { if (inList) { out.push('</ul>'); inList = false; } };
  for (const raw of lines) {
    const line = raw.replace(/\s+$/, '');
    const heading = line.match(/^(#{1,6})\s+(.*)$/);
    if (heading) {
      closeList();
      const level = Math.min(heading[1].length + 2, 6);
      out.push(`<h${level}>${inlineMd(heading[2])}</h${level}>`);
    } else if (/^\s*[-*]\s+/.test(line)) {
      if (!inList) { out.push('<ul>'); inList = true; }
      out.push(`<li>${inlineMd(line.replace(/^\s*[-*]\s+/, ''))}</li>`);
    } else if (!line.trim()) {
      closeList();
    } else {
      closeList();
      out.push(`<p>${inlineMd(line)}</p>`);
    }
  }
  closeList();
  return out.join('\n');
}

function toast(message, kind) {
  toastEl.textContent = message;
  toastEl.className = 'toast show' + (kind ? ' ' + kind : '');
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => { toastEl.className = 'toast'; }, 4200);
}

function fmtDate(value) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  const pad = (n) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function fmtTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  return date.toLocaleTimeString('en-GB', { hour12: false });
}

function badgeSev(severity) {
  return `<span class="badge ${esc(severity)}">${esc(L('sev', severity))}</span>`;
}

function badgeStatus(status) {
  return `<span class="badge ${esc(status)}">${esc(L('status', status))}</span>`;
}

function badgeScan(status) {
  const cls = status === 'completed' ? 'confirmed' : status === 'failed' ? 'critical'
    : status === 'running' ? 'phase' : status === 'cancelled' ? 'unable_to_verify' : 'medium';
  return `<span class="badge ${cls}">${esc(L('scan', status))}</span>`;
}

function badgeBucket(bucket) {
  return `<span class="badge ${BUCKET_CLASS[bucket] || 'info'}">${esc(t('bucket_' + bucket))}</span>`;
}

async function api(path, options) {
  const opts = Object.assign({ headers: { 'Content-Type': 'application/json' } }, options || {});
  const response = await fetch('/api' + path, opts);
  const contentType = response.headers.get('content-type') || '';
  const data = contentType.includes('json') ? await response.json() : await response.text();
  if (!response.ok) {
    const detail = data && data.detail ? data.detail : response.statusText;
    throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
  }
  return data;
}

function cleanup() {
  for (const fn of state.timers) { try { fn(); } catch (err) { /* ignore */ } }
  state.timers = [];
  if (state.stream) { try { state.stream.close(); } catch (err) { /* ignore */ } state.stream = null; }
  state.scan = null;
}

function setTitle(title, subtitle) {
  document.getElementById('page-title').textContent = title;
  document.getElementById('page-sub').textContent = subtitle || '';
  document.title = title + ' · Sentinel AI';
}

function setActiveNav(path) {
  const base = path.startsWith('/scan') ? '/scans' : path;
  for (const link of document.querySelectorAll('#nav a')) {
    link.classList.toggle('active', link.dataset.route === base);
  }
}

function applyChrome() {
  document.documentElement.lang = state.lang;
  document.documentElement.dir = state.lang === 'ar' ? 'rtl' : 'ltr';
  for (const element of document.querySelectorAll('[data-i18n]')) {
    element.textContent = t(element.dataset.i18n);
  }
  const langBtn = document.getElementById('lang-toggle');
  if (langBtn) langBtn.textContent = t('lang_btn');
  const modeBtn = document.getElementById('mode-toggle');
  if (modeBtn) {
    modeBtn.textContent = state.mode === 'simple' ? t('mode_simple') : t('mode_technical');
    modeBtn.classList.toggle('primary', state.mode === 'technical');
  }
  const service = document.getElementById('service-state');
  if (service && service.dataset.connected) {
    service.textContent = service.dataset.connected === '1' ? t('connected') : t('disconnected');
  }
}

function setLang(lang) {
  state.lang = lang;
  localStorage.setItem('sentinel-lang', lang);
  applyChrome();
  route();
}

function setMode(mode) {
  state.mode = mode;
  localStorage.setItem('sentinel-mode', mode);
  applyChrome();
  if (state.scan) renderScanBody();
}

function errorBlock(message) {
  return `<div class="card"><div class="banner danger"><b>${esc(t('error_title'))}</b> ${esc(message)}</div>
    <a class="btn" href="#/dashboard">${esc(t('back_dashboard'))}</a></div>`;
}

function table(headers, rows) {
  if (!rows.length) return `<div class="empty">${esc(t('no_data'))}</div>`;
  return `<div class="table-wrap"><table class="tbl"><thead><tr>${headers.map((h) => `<th>${h}</th>`).join('')}</tr></thead>
    <tbody>${rows.map((row) => `<tr>${row.map((cell) => `<td>${cell}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}

/* --------------------------------------------------------------- routing */
function route() {
  const raw = location.hash.replace(/^#/, '') || '/dashboard';
  const [path, query] = raw.split('?');
  const params = new URLSearchParams(query || '');
  cleanup();
  state.token += 1;
  window.scrollTo({ top: 0 });
  setActiveNav(path);

  if (path === '/' || path === '/dashboard') return renderDashboard();
  if (path === '/new') return renderNewAssessment();
  if (path === '/scans') return renderScans();
  if (path.startsWith('/scan/')) {
    return renderScan(decodeURIComponent(path.split('/')[2] || ''), params.get('tab') || 'overview');
  }
  if (path === '/intel') return renderIntel();
  if (path === '/help') return renderHelp();
  location.hash = '#/dashboard';
  return undefined;
}

/* ------------------------------------------------------------- dashboard */
async function renderDashboard() {
  setTitle(t('dash_title'), t('dash_sub'));
  view.innerHTML = `<div class="loading">${esc(t('loading_stats'))}</div>`;
  try {
    const stats = await api('/stats');
    view.innerHTML = dashboardHtml(stats);
  } catch (error) {
    view.innerHTML = errorBlock(error.message);
  }
}

function dashboardHtml(stats) {
  const sev = stats.severity || {};
  const max = Math.max(...Object.keys(sev).map((key) => Number(sev[key]) || 0), 1);
  const bars = ['critical', 'high', 'medium', 'low', 'info'].map((key) => {
    const value = Number(sev[key]) || 0;
    return `<div class="bar-row"><span>${esc(L('sev', key))}</span>
      <div class="bar"><i style="width:${(value / max) * 100}%;background:${SEV_COLOR[key]}"></i></div>
      <b>${value}</b></div>`;
  }).join('');

  const recent = (stats.recent || []).map((item) => `
    <tr>
      <td><a href="#/scan/${encodeURIComponent(item.id)}"><span class="mono">${esc(item.id)}</span></a></td>
      <td class="ltr">${esc(item.target_url)}</td>
      <td>${esc(item.profile)}</td>
      <td>${badgeScan(item.status)}</td>
      <td>${Number(item.progress) || 0}%</td>
    </tr>`).join('');

  return `
    <div class="banner">
      <b>${esc(t('dash_banner'))}</b> ${esc(t('dash_banner_body'))}
    </div>
    <div class="grid stats">
      <div class="stat"><span>${esc(t('stat_total'))}</span><b>${Number(stats.total_assessments) || 0}</b><small>${esc(t('stat_total_sub'))}</small></div>
      <div class="stat ok"><span>${esc(t('stat_completed'))}</span><b>${Number(stats.completed_assessments) || 0}</b><small>${esc(t('stat_completed_sub'))}</small></div>
      <div class="stat info"><span>${esc(t('stat_active'))}</span><b>${Number(stats.active_assessments) || 0}</b><small>${esc(t('stat_active_sub'))}</small></div>
      <div class="stat critical"><span>${esc(t('stat_critical'))}</span><b>${Number(stats.critical_findings) || 0}</b><small>${esc(t('stat_critical_sub'))}</small></div>
      <div class="stat high"><span>${esc(t('stat_high'))}</span><b>${Number(stats.high_findings) || 0}</b><small>${esc(t('stat_high_sub'))}</small></div>
    </div>
    <div class="grid c2" style="margin-top:18px">
      <div class="card">
        <div class="card-head"><div><h2>${esc(t('sev_dist'))}</h2><div class="card-sub">${esc(t('total_findings', { n: Number(stats.total_findings) || 0 }))}</div></div></div>
        ${bars}
        <div class="btn-row" style="margin-top:14px">
          <a class="btn primary" href="#/new">${esc(t('start_new'))}</a>
          <a class="btn" href="#/scans">${esc(t('view_scans'))}</a>
        </div>
      </div>
      <div class="card">
        <div class="card-head"><div><h2>${esc(t('recent_title'))}</h2><div class="card-sub">${esc(t('recent_sub'))}</div></div></div>
        ${recent ? `<div class="table-wrap"><table class="tbl"><thead><tr><th>${esc(t('th_id'))}</th><th>${esc(t('th_target'))}</th><th>${esc(t('th_profile'))}</th><th>${esc(t('th_status'))}</th><th>${esc(t('th_progress'))}</th></tr></thead><tbody>${recent}</tbody></table></div>` : `<div class="empty">${esc(t('no_assessments'))}</div>`}
      </div>
    </div>
    <div class="grid c3">
      <div class="card"><h3>${esc(t('feature_engine'))}</h3><p class="muted small">${esc(t('feature_engine_body'))}</p></div>
      <div class="card"><h3>${esc(t('feature_scope'))}</h3><p class="muted small">${esc(t('feature_scope_body'))}</p></div>
      <div class="card"><h3>${esc(t('feature_evidence'))}</h3><p class="muted small">${esc(t('feature_evidence_body'))}</p></div>
    </div>`;
}

/* ------------------------------------------------------------------- new */
function renderNewAssessment() {
  setTitle(t('new_title'), t('new_sub'));
  view.innerHTML = `
    <div class="banner danger">
      <b>${esc(t('auth_banner'))}</b> ${esc(t('auth_banner_body'))}
    </div>
    <form id="assessment-form">
      <div class="card">
        <h2>${esc(t('target_section'))}</h2>
        <div class="form-grid">
          <div class="field full">
            <label for="target">${esc(t('target_label'))}</label>
            <input id="target" class="ltr" type="text" placeholder="https://www.example.com" autocomplete="off" required>
            <div class="hint">${esc(t('target_hint'))}</div>
          </div>
          <div class="field">
            <label for="authorized_by">${esc(t('authorized_by_label'))}</label>
            <input id="authorized_by" type="text" placeholder="${esc(t('authorized_by_ph'))}" required>
          </div>
          <div class="field">
            <label for="program_name">${esc(t('program_label'))}</label>
            <input id="program_name" type="text" placeholder="Internal Security Review">
          </div>
          <div class="field">
            <label for="policy_url">${esc(t('policy_label'))}</label>
            <input id="policy_url" class="ltr" type="text" placeholder="https://example.com/security-policy">
          </div>
          <div class="field full">
            <label class="check"><input type="checkbox" id="authorization" required>
              <span>${esc(t('auth_check'))}</span></label>
          </div>
        </div>
      </div>

      <div class="card">
        <h2>${esc(t('profile_section'))}</h2>
        <div class="form-grid">
          <div class="field">
            <label for="profile">${esc(t('profile_label'))}</label>
            <select id="profile">
              <option value="passive">${esc(t('profile_passive'))}</option>
              <option value="standard" selected>${esc(t('profile_standard'))}</option>
              <option value="deep">${esc(t('profile_deep'))}</option>
            </select>
            <div class="hint" id="profile-hint">${esc(t('hint_standard'))}</div>
          </div>
          <div class="field">
            <label for="timeout">${esc(t('timeout_label'))}</label>
            <input id="timeout" type="number" min="1" max="60" value="8">
          </div>
        </div>
      </div>

      <div class="card">
        <h2>${esc(t('scope_section'))}</h2>
        <div class="form-grid">
          <div class="field">
            <label for="allowed_hosts">${esc(t('hosts_label'))}</label>
            <textarea id="allowed_hosts" placeholder="example.com&#10;www.example.com&#10;*.api.example.com"></textarea>
            <div class="hint">${esc(t('hosts_hint'))}</div>
          </div>
          <div class="field">
            <label for="allowed_paths">${esc(t('paths_label'))}</label>
            <textarea id="allowed_paths" placeholder="/">/</textarea>
            <div class="hint">${esc(t('paths_hint'))}</div>
          </div>
          <div class="field">
            <label for="denied_paths">${esc(t('denied_label'))}</label>
            <textarea id="denied_paths" placeholder="/logout&#10;/admin/delete"></textarea>
            <div class="hint">${esc(t('denied_hint'))}</div>
          </div>
          <div class="field">
            <label for="allowed_ip_ranges">${esc(t('ipranges_label'))}</label>
            <textarea id="allowed_ip_ranges" placeholder="203.0.113.0/24"></textarea>
            <div class="hint">${esc(t('ipranges_hint'))}</div>
          </div>
          <div class="field full">
            <label class="check"><input type="checkbox" id="private_mode">
              <span><b>${esc(t('private_mode'))}</b> ${esc(t('private_mode_body'))}</span></label>
          </div>
        </div>

        <details class="advanced">
          <summary>${esc(t('advanced_summary'))}</summary>
          <div class="form-grid" style="margin-top:12px">
            <div class="field">
              <label for="rps">${esc(t('rps_label'))}</label>
              <input id="rps" type="number" min="0.1" max="50" step="0.1" value="2">
            </div>
            <div class="field">
              <label for="max_requests">${esc(t('maxreq_label'))}</label>
              <input id="max_requests" type="number" min="1" max="5000" value="150">
            </div>
          </div>
        </details>

        <div class="btn-row" style="margin-top:16px">
          <button type="button" class="btn" id="preview-scope">${esc(t('preview_btn'))}</button>
          <span class="muted small">${esc(t('preview_note'))}</span>
        </div>
        <div id="scope-preview" class="scope-preview"></div>
      </div>

      <div class="btn-row">
        <button type="submit" class="btn primary" id="start-btn">${esc(t('start_btn'))}</button>
        <a class="btn ghost" href="#/dashboard">${esc(t('cancel_btn'))}</a>
        <span class="muted small">${esc(t('audit_note'))}</span>
      </div>
    </form>`;

  const target = document.getElementById('target');
  const hosts = document.getElementById('allowed_hosts');
  const profile = document.getElementById('profile');
  const profileHint = document.getElementById('profile-hint');
  profile.addEventListener('change', () => { profileHint.textContent = t('hint_' + profile.value); });

  target.addEventListener('blur', () => {
    try {
      const raw = target.value.trim();
      if (!raw) return;
      const url = new URL(raw.includes('://') ? raw : 'https://' + raw);
      if (!hosts.value.trim()) hosts.value = url.hostname;
    } catch (err) { /* ignore */ }
  });

  document.getElementById('preview-scope').addEventListener('click', async () => {
    const box = document.getElementById('scope-preview');
    box.innerHTML = `<div class="muted small">${esc(t('checking'))}</div>`;
    try {
      const payload = collectForm();
      const data = await api('/scope/preview', { method: 'POST', body: JSON.stringify(payload) });
      const scope = data.scope || {};
      box.innerHTML = `<div class="card" style="margin:10px 0 0">
        <h3>${esc(t('applied_scope'))}</h3>
        <div class="kv">
          <div><span>Hosts</span><b>${esc((scope.allowed_hosts || []).join(', '))}</b></div>
          <div><span>Paths</span><b>${esc((scope.allowed_paths || []).join(', '))}</b></div>
          <div><span>Denied</span><b>${esc((scope.denied_paths || []).join(', ') || '—')}</b></div>
          <div><span>Ports</span><b>${esc((scope.allowed_ports || []).join(', '))}</b></div>
          <div><span>DNS</span><b>${esc((data.resolved_addresses || []).join(', ') || t('dns_unresolved'))}</b></div>
        </div>
        ${(data.warnings || []).map((w) => `<div class="banner">${esc(w)}</div>`).join('')}
      </div>`;
    } catch (error) {
      box.innerHTML = `<div class="banner danger">${esc(error.message)}</div>`;
    }
  });

  document.getElementById('assessment-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!document.getElementById('authorization').checked) {
      toast(t('need_auth'), 'error');
      return;
    }
    const payload = collectForm();
    if (!payload.target_url) { toast(t('need_target'), 'error'); return; }
    if (payload.authorized_by.length < 2) { toast(t('need_authorizer'), 'error'); return; }
    const button = document.getElementById('start-btn');
    button.disabled = true;
    button.textContent = t('creating');
    try {
      const data = await api('/assessments', { method: 'POST', body: JSON.stringify(payload) });
      toast(t('started_toast'), 'ok');
      location.hash = `#/scan/${encodeURIComponent(data.id)}`;
    } catch (error) {
      toast(error.message, 'error');
      button.disabled = false;
      button.textContent = t('start_btn');
    }
  });
}

function collectForm() {
  const get = (id) => document.getElementById(id);
  const list = (id) => get(id).value.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean);
  return {
    target_url: get('target').value.trim(),
    authorization_confirmed: get('authorization').checked,
    authorized_by: get('authorized_by').value.trim(),
    program_name: get('program_name').value.trim(),
    policy_url: get('policy_url').value.trim(),
    profile: get('profile').value,
    scope: {
      allowed_hosts: list('allowed_hosts').length ? list('allowed_hosts') : null,
      allowed_paths: list('allowed_paths').length ? list('allowed_paths') : ['/'],
      denied_paths: list('denied_paths'),
      allowed_ip_ranges: list('allowed_ip_ranges'),
      allow_private_networks: get('private_mode').checked,
      requests_per_second: Number(get('rps').value || 2),
      max_requests: Number(get('max_requests').value || 150),
      timeout_seconds: Number(get('timeout').value || 8),
    },
  };
}

/* ----------------------------------------------------------------- scans */
async function renderScans() {
  setTitle(t('scans_title'), t('scans_sub'));
  view.innerHTML = `<div class="loading">${esc(t('loading'))}</div>`;
  try {
    const data = await api('/assessments?limit=100');
    const rows = (data.assessments || []).map((item) => [
      `<a href="#/scan/${encodeURIComponent(item.id)}"><span class="mono">${esc(item.id)}</span></a>`,
      `<span class="ltr">${esc(item.target_url)}</span>`,
      esc(item.profile),
      badgeScan(item.status),
      `${Number(item.progress) || 0}%`,
      esc(fmtDate(item.created_at)),
    ]);
    view.innerHTML = `<div class="card">
      <div class="card-head"><div><h2>${esc(t('scans_log'))}</h2><div class="card-sub">${esc(t('records_count', { n: rows.length }))}</div></div>
      <a class="btn primary" href="#/new">${esc(t('new_btn'))}</a></div>
      ${table([t('th_id'), t('th_target'), t('th_profile'), t('th_status'), t('th_progress'), t('th_date')], rows)}
    </div>`;
  } catch (error) {
    view.innerHTML = errorBlock(error.message);
  }
}

/* ------------------------------------------------------------- scan page */
async function renderScan(id, tab) {
  if (!id) { location.hash = '#/scans'; return; }
  const token = state.token;
  setTitle(t('scan_title'), id);
  view.innerHTML = `<div class="loading">${esc(t('loading_scan'))}</div>`;
  try {
    const record = await api('/assessments/' + encodeURIComponent(id));
    const [findingsData, surfaceData, eventsData, auditData] = await Promise.all([
      api(`/assessments/${encodeURIComponent(id)}/findings`),
      api(`/assessments/${encodeURIComponent(id)}/surface`),
      api(`/assessments/${encodeURIComponent(id)}/events`),
      api(`/assessments/${encodeURIComponent(id)}/audit`),
    ]);
    if (token !== state.token) return;
    state.scan = {
      id, record, tab,
      findings: findingsData.findings || [],
      surface: surfaceData || { nodes: [], edges: [] },
      events: eventsData.events || [],
      audit: auditData.entries || [],
      remediation: null,
      compare: null,
      compareBase: null,
    };
    setTitle(t('scan_of', { id }), record.target_url);
    renderScanBody();
    startLive(id, token);
  } catch (error) {
    if (token === state.token) view.innerHTML = errorBlock(error.message);
  }
}

function scanTabs(id, active) {
  const items = [
    ['overview', t('tab_overview')], ['findings', t('tab_findings')], ['surface', t('tab_surface')],
    ['remediation', t('tab_remediation')], ['compare', t('tab_compare')],
    ['analysis', t('tab_analysis')], ['logs', t('tab_logs')], ['report', t('tab_report')],
  ];
  return `<div class="tabs">${items.map(([key, label]) => {
    const count = key === 'findings' ? ` <span class="count">(${state.scan.findings.length})</span>` : '';
    return `<a href="#/scan/${encodeURIComponent(id)}?tab=${key}" class="${active === key ? 'active' : ''}">${esc(label)}${count}</a>`;
  }).join('')}</div>`;
}

function renderScanBody() {
  const scan = state.scan;
  const record = scan.record;
  const summary = record.summary || {};
  const coverage = summary.coverage || {};
  const progress = Number(record.progress) || 0;
  const running = !TERMINAL.includes(record.status);

  const header = `
    <div class="scan-head">
      <div class="scan-title">
        <h2>${esc(record.target_url)}</h2>
        <div class="scan-meta">
          ${badgeScan(record.status)}
          <span class="badge info">${esc(record.profile)}</span>
          <span class="chip">${esc(fmtDate(record.created_at))}</span>
          <span class="chip">${esc(t('authorized_chip', { name: record.authorized_by || '—' }))}</span>
          ${record.program_name ? `<span class="chip">${esc(record.program_name)}</span>` : ''}
        </div>
      </div>
      <div class="scan-progress">
        <div class="muted small" id="progress-text">${esc(t('phase_text', { phase: record.phase || record.status, pct: progress }))}</div>
        <div class="progress"><i id="progress-bar" style="width:${progress}%"></i></div>
        <div class="btn-row" style="margin-top:8px">
          ${running ? `<button class="btn small danger" id="cancel-scan">${esc(t('cancel_scan'))}</button>` : ''}
          ${record.status === 'completed' ? `<a class="btn small" href="/api/assessments/${encodeURIComponent(record.id)}/report/html?inline=1" target="_blank" rel="noopener">${esc(t('open_html'))}</a>` : ''}
        </div>
        ${record.error ? `<div class="muted small" style="margin-top:6px;color:#fca5a5">${esc(record.error)}</div>` : ''}
      </div>
    </div>`;

  let body = '';
  if (scan.tab === 'overview') body = overviewTab(summary, coverage, record);
  else if (scan.tab === 'findings') body = findingsTab();
  else if (scan.tab === 'surface') body = surfaceTab();
  else if (scan.tab === 'remediation') body = `<div id="remediation-box"><div class="loading">${esc(t('loading'))}</div></div>`;
  else if (scan.tab === 'compare') body = `<div id="compare-box"><div class="loading">${esc(t('loading'))}</div></div>`;
  else if (scan.tab === 'analysis') body = analysisTab(record);
  else if (scan.tab === 'logs') body = logsTab(scan.events, running);
  else body = reportTab(record);

  view.innerHTML = header + scanTabs(record.id, scan.tab) + body;

  const cancel = document.getElementById('cancel-scan');
  if (cancel) {
    cancel.addEventListener('click', async () => {
      cancel.disabled = true;
      try {
        await api(`/assessments/${encodeURIComponent(record.id)}/cancel`, { method: 'POST' });
        toast(t('cancel_sent'), 'ok');
      } catch (error) {
        toast(error.message, 'error');
        cancel.disabled = false;
      }
    });
  }

  if (scan.tab === 'findings') wireFindingsFilters();
  if (scan.tab === 'remediation') loadRemediation();
  if (scan.tab === 'compare') loadCompareOptions();
}

function overviewTab(summary, coverage, record) {
  const counts = summary.severity_counts || {};
  const cards = ['critical', 'high', 'medium', 'low', 'info'].map((key) => `
    <div class="stat ${key}"><span>${esc(L('sev', key))}</span><b>${Number(counts[key]) || 0}</b><small>Severity · ${esc(key)}</small></div>`).join('');
  const status = summary.status_counts || {};
  const chains = (summary.chains || []).map((chain) => `
    <div class="chain">
      <h4>${esc(chain.id)} — ${esc(chain.title)} ${badgeStatus(chain.status)}
        ${chain.hypothetical ? `<span class="badge suspected">${esc(t('hypothetical'))}</span>` : ''}</h4>
      <p class="small">${esc(chain.narrative)}</p>
      <ol>${(chain.steps || []).map((step) => `<li><span class="mono">${esc(step.finding_id)}</span> — ${esc(step.title)} (${esc(L('status', step.status))})</li>`).join('')}</ol>
      <p class="note">${esc(chain.note || '')}</p>
    </div>`).join('');
  const live = record.status === 'running' || record.status === 'queued'
    ? `<div class="card"><h3>${esc(t('logs_title'))}</h3><div class="log-list" id="live-log"></div></div>` : '';
  const limitations = (summary.limitations || []).map((item) => `<li>${esc(item)}</li>`).join('');

  return `
    <div class="grid stats">${cards}</div>
    <div class="grid c2" style="margin-top:18px">
      <div class="card">
        <div class="card-head"><div><h2>${esc(t('grade_title'))}</h2><div class="card-sub">${esc(t('grade_sub'))}</div></div></div>
        <div style="display:flex;align-items:baseline;gap:12px">
          <div style="font-size:44px;font-weight:800;color:${Number(summary.risk_score) >= 40 ? 'var(--warn)' : 'var(--accent)'}">${Number(summary.risk_score) || 0}</div>
          <div class="muted">/ 100</div>
          <div>${esc(summary.rating || t('grading_pending'))}</div>
        </div>
        <div class="muted small" style="margin-top:8px">${esc(summary.statement || '')}</div>
        <div class="kv" style="margin-top:14px">
          <div><span>${esc(L('status', 'confirmed'))}</span><b>${Number(status.confirmed) || 0}</b></div>
          <div><span>${esc(L('status', 'suspected'))}</span><b>${Number(status.suspected) || 0}</b></div>
          <div><span>${esc(L('status', 'informational'))}</span><b>${Number(status.informational) || 0}</b></div>
          <div><span>${esc(L('status', 'inconclusive'))}</span><b>${Number(status.inconclusive) || 0}</b></div>
          <div><span>${esc(L('status', 'unable_to_verify'))}</span><b>${Number(status.unable_to_verify) || 0}</b></div>
          <div><span>${esc(L('status', 'rejected'))}</span><b>${Number(status.rejected) || 0}</b></div>
        </div>
      </div>
      <div class="card">
        <h2>${esc(t('coverage_title'))}</h2>
        <div class="kv">
          <div><span>${esc(t('cov_pages'))}</span><b>${Number(coverage.pages_crawled) || 0}</b></div>
          <div><span>${esc(t('cov_forms'))}</span><b>${Number(coverage.forms) || 0}</b></div>
          <div><span>${esc(t('cov_params'))}</span><b>${Number(coverage.parameters) || 0}</b></div>
          <div><span>${esc(t('cov_requests'))}</span><b>${Number(coverage.requests_sent) || 0} / ${Number(coverage.request_budget) || 0}</b></div>
          <div><span>${esc(t('cov_blocked'))}</span><b>${Number(coverage.blocked_requests) || 0}</b></div>
          <div><span>${esc(t('cov_elapsed'))}</span><b>${Number(coverage.elapsed_seconds) || 0}s</b></div>
        </div>
        <div class="muted small" style="margin-top:8px">
          ${esc(t('scope_label'))} ${esc(((coverage.scope || {}).allowed_hosts || []).join(', ') || '—')}
        </div>
        <div style="margin-top:8px">${(coverage.technologies || []).map((tech) => `<span class="chip">${esc(tech)}</span>`).join('') || `<span class="muted small">${esc(t('no_tech'))}</span>`}</div>
      </div>
    </div>
    <div class="card">
      <h2>${esc(t('chains_title'))}</h2>
      ${chains || `<div class="empty">${esc(t('chains_empty'))}</div>`}
    </div>
    ${live}
    <div class="card">
      <h2>${esc(t('limitations_title'))}</h2>
      <div class="prose"><ul>${limitations || `<li>${esc(t('no_limitations'))}</li>`}</ul></div>
    </div>`;
}

function findingsTab() {
  const simpleBanner = state.mode === 'simple'
    ? `<div class="banner info">${esc(t('simple_hint'))}</div>` : '';
  return `
    ${simpleBanner}
    <div class="card">
      <div class="card-head"><div><h2>${esc(t('findings_title'))}</h2><div class="card-sub" id="findings-count"></div></div></div>
      <div class="form-grid" style="margin-bottom:14px">
        <div class="field"><label for="f-sev">${esc(t('filter_sev'))}</label>
          <select id="f-sev"><option value="">${esc(t('filter_all'))}</option>${['critical', 'high', 'medium', 'low', 'info'].map((k) => `<option value="${k}">${esc(L('sev', k))}</option>`).join('')}</select></div>
        <div class="field"><label for="f-status">${esc(t('filter_status'))}</label>
          <select id="f-status"><option value="">${esc(t('filter_all'))}</option>${Object.keys(LABELS[state.lang].status).map((k) => `<option value="${k}">${esc(L('status', k))}</option>`).join('')}</select></div>
        <div class="field"><label for="f-conf">${esc(t('filter_conf'))}</label>
          <select id="f-conf"><option value="">${esc(t('filter_all'))}</option>${['high', 'medium', 'low'].map((k) => `<option value="${k}">${esc(L('conf', k))}</option>`).join('')}</select></div>
        <div class="field"><label for="f-q">${esc(t('filter_search'))}</label>
          <input id="f-q" type="text" placeholder="${esc(t('search_ph'))}"></div>
      </div>
      <div id="findings-list"></div>
    </div>`;
}

function wireFindingsFilters() {
  for (const id of ['f-sev', 'f-status', 'f-conf']) {
    document.getElementById(id).addEventListener('change', renderFindingsList);
  }
  document.getElementById('f-q').addEventListener('input', renderFindingsList);
  renderFindingsList();
}

function renderFindingsList() {
  const sev = document.getElementById('f-sev').value;
  const status = document.getElementById('f-status').value;
  const conf = document.getElementById('f-conf').value;
  const query = document.getElementById('f-q').value.trim().toLowerCase();
  const list = state.scan.findings.filter((finding) => {
    if (sev && finding.severity !== sev) return false;
    if (status && finding.status !== status) return false;
    if (conf && finding.confidence !== conf) return false;
    if (query) {
      const haystack = [finding.title, finding.url, finding.cve, finding.description, finding.cwe]
        .join(' ').toLowerCase();
      if (!haystack.includes(query)) return false;
    }
    return true;
  });
  document.getElementById('findings-count').textContent =
    t('findings_count', { shown: list.length, total: state.scan.findings.length });
  const container = document.getElementById('findings-list');
  const card = state.mode === 'simple' ? simpleFindingCard : technicalFindingCard;
  container.innerHTML = list.length
    ? list.map(card).join('')
    : `<div class="empty">${esc(t('findings_empty'))}</div>`;
}

function explanationFor(finding) {
  const explanations = ((state.scan.record.ai || {}).explanations) || [];
  return explanations.find((item) => item.finding_id === finding.id) || null;
}

function simpleFindingCard(finding) {
  const explanation = explanationFor(finding);
  const ar = state.lang === 'ar';
  const title = ar && explanation && explanation.title_ar ? explanation.title_ar : finding.title;
  const plain = ar && explanation
    ? (explanation.plain_ar || explanation.plain || finding.description)
    : finding.description;
  const statePlain = ar && explanation
    ? (explanation.state_plain_ar || explanation.state_plain || L('status', finding.status))
    : L('status', finding.status);
  const action = ar && explanation
    ? (explanation.action_ar || explanation.action || finding.remediation)
    : ((explanation && explanation.action) || finding.remediation);
  return `<details class="finding simple">
    <summary>
      <div class="finding-head">
        <div class="finding-id">${esc(finding.id)}</div>
        <h3>${esc(title)}</h3>
        <div class="furl">${esc(finding.url)}</div>
      </div>
      <div class="finding-badges">
        ${badgeSev(finding.severity)}${badgeStatus(finding.status)}
      </div>
    </summary>
    <div class="finding-body">
      <p class="muted small">${esc(statePlain)}</p>
      <h4>${esc(t('what_happened'))}</h4><p>${esc(plain)}</p>
      <h4>${esc(t('what_to_do'))}</h4><p>${esc(action)}</p>
    </div>
  </details>`;
}

function technicalFindingCard(finding) {
  const evidence = JSON.stringify(finding.evidence || [], null, 2);
  const history = (finding.verification_history || []).map((entry) =>
    `<li><span class="mono">${esc(entry.stage)} · ${esc(entry.method)}</span> → <b>${esc(entry.result)}</b>: ${esc(entry.explanation)}${(entry.evidence_refs || []).length ? ` <code>${esc((entry.evidence_refs || []).join(', '))}</code>` : ''}</li>`).join('');
  const breakdown = (finding.confidence_breakdown || []).map((item) =>
    `<li><b>${esc(item.factor)}</b>: ${Number(item.awarded) || 0}/${Number(item.weight) || 0} — ${esc(item.reason)}</li>`).join('');
  const score = finding.confidence_score === null || finding.confidence_score === undefined
    ? '—' : `${Number(finding.confidence_score)}/100`;
  return `<details class="finding">
    <summary>
      <div class="finding-head">
        <div class="finding-id">${esc(finding.id)}</div>
        <h3>${esc(finding.title)}</h3>
        <div class="furl">${esc(finding.url)}</div>
      </div>
      <div class="finding-badges">
        ${badgeSev(finding.severity)}${badgeStatus(finding.status)}
        <span class="badge info">${esc(t('conf_prefix', { v: L('conf', finding.confidence) }))}</span>
      </div>
    </summary>
    <div class="finding-body">
      <div class="kv">
        <div><span>${esc(t('f_category'))}</span><b>${esc(L('cat', finding.category))}</b></div>
        <div><span>${esc(t('f_conf_score'))}</span><b>${esc(score)}</b></div>
        <div><span>${esc(t('f_exploit'))}</span><b>${esc(L('exploit', finding.exploitability || 'not_assessed'))}</b></div>
        <div><span>${esc(t('f_cvss'))}</span><b>${finding.cvss === null || finding.cvss === undefined ? '—' : esc(finding.cvss)}</b></div>
        <div><span>${esc(t('f_cwe'))}</span><b>${esc(finding.cwe || '—')}</b></div>
        <div><span>${esc(t('f_cve'))}</span><b>${esc(finding.cve || '—')}</b></div>
        <div><span>${esc(t('f_owasp'))}</span><b>${esc(finding.owasp || '—')}</b></div>
        <div><span>${esc(t('f_param'))}</span><b>${esc(finding.param || '—')}</b></div>
        <div><span>${esc(t('f_method'))}</span><b>${esc(finding.method || 'GET')}</b></div>
        <div><span>${esc(t('f_detection'))}</span><b>${esc(finding.detection_method || '—')}</b></div>
      </div>
      <h4>${esc(t('f_description'))}</h4><p>${esc(finding.description)}</p>
      <h4>${esc(t('f_impact'))}</h4><p>${esc(finding.impact)}</p>
      ${finding.state_reason ? `<h4>${esc(t('f_state_reason'))}</h4><p>${esc(finding.state_reason)}</p>` : ''}
      ${finding.validated_by ? `<h4>${esc(t('f_validation'))}</h4><p>${esc(finding.validated_by)}</p>` : ''}
      ${history ? `<h4>${esc(t('f_history'))}</h4><div class="prose"><ul>${history}</ul></div>` : ''}
      ${breakdown ? `<h4>${esc(t('f_breakdown'))}</h4><div class="prose"><ul>${breakdown}</ul></div>` : ''}
      ${finding.coverage_note ? `<h4>${esc(t('f_coverage_note'))}</h4><p class="muted small">${esc(finding.coverage_note)}</p>` : ''}
      <h4>${esc(t('f_evidence'))}</h4><pre class="evidence">${esc(evidence)}</pre>
      <h4>${esc(t('f_remediation'))}</h4><p>${esc(finding.remediation)}</p>
    </div>
  </details>`;
}

/* ----------------------------------------------------------- remediation */
async function loadRemediation() {
  const scan = state.scan;
  const token = state.token;
  const box = document.getElementById('remediation-box');
  if (!box) return;
  try {
    if (!scan.remediation) {
      scan.remediation = await api(`/assessments/${encodeURIComponent(scan.id)}/remediation`);
    }
    if (token !== state.token || !document.getElementById('remediation-box')) return;
    renderRemediation(scan.remediation);
  } catch (error) {
    if (token === state.token && document.getElementById('remediation-box')) {
      document.getElementById('remediation-box').innerHTML = `<div class="banner danger">${esc(error.message)}</div>`;
    }
  }
}

function renderRemediation(plan) {
  const box = document.getElementById('remediation-box');
  if (!box) return;
  const steps = (plan.steps || []).map((step) => {
    const guidance = step.guidance || {};
    const summary = state.lang === 'ar' && guidance.plain_ar ? guidance.plain_ar : guidance.root_cause || step.title;
    return `<details class="finding">
      <summary>
        <div class="finding-head">
          <div class="finding-id">${esc(L('cat', step.category))}</div>
          <h3>${esc(step.title)}</h3>
          <div class="furl">${esc(summary)}</div>
        </div>
        <div class="finding-badges">
          ${badgeSev(step.priority)}
          <span class="badge info">${step.finding_count}</span>
        </div>
      </summary>
      <div class="finding-body">
        <p class="muted small">${esc(t('rem_findings', { ids: (step.finding_ids || []).join(', ') }))}</p>
        ${guidance.focus ? `<h4>${esc(t('rem_focus'))}</h4><p>${esc(guidance.focus)}</p>` : ''}
        ${guidance.first_step ? `<h4>${esc(t('rem_first_step'))}</h4><p>${esc(guidance.first_step)}</p>` : ''}
        <h4>${esc(t('rem_root_cause'))}</h4><p>${esc(guidance.root_cause || '')}</p>
        <h4>${esc(t('rem_fix'))}</h4>
        <div class="prose"><ol>${(guidance.fix || []).map((item) => `<li>${esc(item)}</li>`).join('')}</ol></div>
        ${guidance.config_example ? `<h4>${esc(t('rem_config'))}</h4><pre class="evidence">${esc(guidance.config_example)}</pre>` : ''}
        <h4>${esc(t('rem_verify'))}</h4>
        <div class="prose"><ul>${(guidance.verify || []).map((item) => `<li>${esc(item)}</li>`).join('')}</ul></div>
        <h4>${esc(t('rem_refs'))}</h4>
        <div class="prose"><ul>${(guidance.references || []).map((url) => `<li><a class="ltr" href="${esc(url)}" target="_blank" rel="noopener">${esc(url)}</a></li>`).join('')}</ul></div>
      </div>
    </details>`;
  }).join('');

  box.innerHTML = `
    <div class="banner info"><b>${esc(t('remediation_sub'))}</b></div>
    <div class="card">
      <div class="card-head"><div><h2>${esc(t('remediation_title'))}</h2>
        <div class="card-sub">${esc(t('rem_material', { n: Number(plan.material_findings) || 0 }))}</div></div></div>
      ${steps || `<div class="empty">${esc(t('remediation_empty'))}</div>`}
      <p class="muted small" style="margin-top:12px">${esc(plan.note || t('remediation_note'))}</p>
    </div>`;
}

/* --------------------------------------------------------------- compare */
async function loadCompareOptions() {
  const scan = state.scan;
  const token = state.token;
  const box = document.getElementById('compare-box');
  if (!box) return;
  try {
    if (scan.compare) {
      renderCompareResult(scan.compare);
      return;
    }
    const data = await api('/assessments?limit=100');
    if (token !== state.token || !document.getElementById('compare-box')) return;
    const candidates = (data.assessments || []).filter((item) =>
      item.id !== scan.id && item.host === scan.record.host);
    if (!candidates.length) {
      box.innerHTML = `<div class="card"><h2>${esc(t('compare_title'))}</h2>
        <p class="muted small">${esc(t('compare_sub'))}</p>
        <div class="empty">${esc(t('compare_none'))}</div></div>`;
      return;
    }
    box.innerHTML = `<div class="card">
      <h2>${esc(t('compare_title'))}</h2>
      <p class="muted small">${esc(t('compare_sub'))}</p>
      <div class="btn-row" style="margin-top:12px">
        <div class="field" style="min-width:300px">
          <label for="compare-base">${esc(t('compare_base_label'))}</label>
          <select id="compare-base">${candidates.map((item) =>
            `<option value="${esc(item.id)}">${esc(item.id)} — ${esc(fmtDate(item.created_at))} (${esc(item.profile)})</option>`).join('')}</select>
        </div>
        <button class="btn primary" id="compare-run" style="align-self:flex-end">${esc(t('compare_run'))}</button>
      </div>
      <div id="compare-result" style="margin-top:14px"></div>
    </div>`;
    document.getElementById('compare-run').addEventListener('click', runCompare);
  } catch (error) {
    if (token === state.token && document.getElementById('compare-box')) {
      document.getElementById('compare-box').innerHTML = `<div class="banner danger">${esc(error.message)}</div>`;
    }
  }
}

async function runCompare() {
  const scan = state.scan;
  const token = state.token;
  const baseId = document.getElementById('compare-base').value;
  const button = document.getElementById('compare-run');
  const result = document.getElementById('compare-result');
  button.disabled = true;
  result.innerHTML = `<div class="muted small">${esc(t('compare_running'))}</div>`;
  try {
    const data = await api(`/assessments/${encodeURIComponent(baseId)}/compare/${encodeURIComponent(scan.id)}`);
    if (token !== state.token) return;
    scan.compare = data;
    scan.compareBase = baseId;
    renderCompareResult(data);
  } catch (error) {
    if (token === state.token && document.getElementById('compare-result')) {
      document.getElementById('compare-result').innerHTML = `<div class="banner danger">${esc(error.message)}</div>`;
    }
  } finally {
    const btn = document.getElementById('compare-run');
    if (btn) btn.disabled = false;
  }
}

function compareExplanation(item) {
  if (state.lang !== 'ar') return item.explanation || '';
  const p = item.params || {};
  const vars = {
    path: p.path || '', id: p.related_id || '',
    category: L('cat', p.category || item.category || ''),
  };
  if (item.reason === 'severity_changed') { vars.from = L('sev', p.from); vars.to = L('sev', p.to); }
  if (item.reason === 'confidence_changed') { vars.from = L('conf', p.from); vars.to = L('conf', p.to); }
  return t('cmp_' + (item.reason || item.bucket), vars);
}

function renderCompareResult(data) {
  const box = document.getElementById('compare-box');
  if (!box) return;
  const buckets = ['new', 'persistent', 'severity_changed', 'confidence_changed', 'resolved_verified', 'not_observed'];
  const counts = data.counts || {};
  const cards = buckets.map((bucket) => `
    <div class="stat"><span>${esc(t('bucket_' + bucket))}</span><b>${Number(counts[bucket]) || 0}</b></div>`).join('');
  const rows = (data.items || []).map((item) => [
    `<span class="mono">${esc(item.finding_id)}</span>`,
    esc(item.title),
    badgeSev(item.severity),
    badgeBucket(item.bucket),
    esc(compareExplanation(item)),
  ]);
  box.innerHTML = `
    <div class="card">
      <div class="card-head"><div><h2>${esc(t('compare_title'))}</h2>
        <div class="card-sub">${esc(data.base_id)} → ${esc(data.new_id)}</div></div></div>
      <div class="banner info">${esc(state.lang === 'ar' ? t('compare_statement') : (data.statement || ''))}</div>
      <p class="muted small">${esc(t('compare_profile', {
        profile: data.new_profile || '—',
        active: data.new_active_probes ? t('active_yes') : t('active_no'),
      }))}</p>
      <div class="grid stats" style="margin-top:12px">${cards}</div>
      <div style="margin-top:16px">${table([t('th_id'), t('findings_title'), t('filter_sev'), t('th_bucket'), t('th_explanation')], rows)}</div>
    </div>`;
}

/* --------------------------------------------------------------- surface */
function surfaceTab() {
  const nodes = state.scan.surface.nodes || [];
  const edges = state.scan.surface.edges || [];
  const byKind = (kind) => nodes.filter((node) => node.kind === kind);
  const pageRows = byKind('page').map((node) => [
    `<span class="ltr">${esc(node.url)}</span>`,
    esc((node.meta || {}).status ?? '—'),
    esc((node.meta || {}).depth ?? '—'),
  ]);
  const formRows = byKind('form').map((node) => [
    `<span class="ltr">${esc(node.url)}</span>`,
    esc((node.meta || {}).method || 'GET'),
    (node.meta || {}).login ? `<span class="badge medium">${esc(t('login_badge'))}</span>` : '—',
    (node.meta || {}).csrf ? t('csrf_present') : t('csrf_absent'),
  ]);
  const paramRows = byKind('parameter').map((node) => [
    `<span class="mono">${esc(node.label)}</span>`,
    `<span class="ltr">${esc(node.url)}</span>`,
    esc((node.meta || {}).type || (node.meta || {}).sample_value || '—'),
  ]);
  const endpointRows = byKind('endpoint').map((node) => [
    `<span class="ltr">${esc(node.url)}</span>`,
    esc((node.meta || {}).source || '—'),
  ]);
  const techRows = byKind('technology').map((node) => [
    esc(node.label),
    esc((node.meta || {}).version || '—'),
    esc((node.meta || {}).category || '—'),
  ]);
  const depRows = byKind('dependency').map((node) => [`<span class="ltr">${esc(node.url)}</span>`]);
  const externalRows = byKind('external').map((node) => [`<span class="ltr">${esc(node.url)}</span>`]);

  return `
    <div class="grid stats">
      <div class="stat info"><span>${esc(t('cov_pages'))}</span><b>${byKind('page').length}</b></div>
      <div class="stat"><span>${esc(t('cov_forms'))}</span><b>${byKind('form').length}</b></div>
      <div class="stat medium"><span>${esc(t('cov_params'))}</span><b>${byKind('parameter').length}</b></div>
      <div class="stat high"><span>${esc(t('surface_endpoints'))}</span><b>${byKind('endpoint').length}</b></div>
      <div class="stat ok"><span>${esc(t('stat_edges'))}</span><b>${edges.length}</b></div>
    </div>
    <div class="card"><h2>${esc(t('surface_pages'))}</h2>${table([t('th_url'), t('th_status'), t('th_depth')], pageRows)}</div>
    <div class="grid c2">
      <div class="card"><h2>${esc(t('surface_forms'))}</h2>${table([t('th_action'), t('f_method'), t('th_login'), t('th_csrf')], formRows)}</div>
      <div class="card"><h2>${esc(t('surface_params'))}</h2>${table([t('th_name'), t('th_page'), t('th_example')], paramRows)}</div>
      <div class="card"><h2>${esc(t('surface_endpoints'))}</h2>${table([t('th_url'), t('th_source')], endpointRows)}</div>
      <div class="card"><h2>${esc(t('surface_tech'))}</h2>${table([t('th_tech'), t('th_version'), t('th_cat')], techRows)}</div>
    </div>
    <div class="grid c2">
      <div class="card"><h2>${esc(t('surface_js'))}</h2>${table([t('th_file')], depRows)}</div>
      <div class="card"><h2>${esc(t('surface_external'))}</h2>${table([t('th_host')], externalRows)}</div>
    </div>`;
}

/* -------------------------------------------------------------- analysis */
function analysisTab(record) {
  const ai = record.ai || {};
  if (!ai || !ai.mode) {
    return `<div class="card"><div class="empty">${esc(t('ai_pending'))}</div></div>`;
  }
  const hypotheses = (ai.hypotheses || []).map((item) => `
    <div class="hypothesis"><span class="hid">${esc(item.id)}</span> — ${esc(item.statement)}
      <div class="muted small">${esc(t('ai_basis', { basis: (item.basis || []).join(', '), test: item.suggested_safe_validation }))}</div>
    </div>`).join('');
  const contradictions = (ai.contradictions || []).map((item) => `<li><b>${esc(item.title)}</b>: ${esc(item.detail)}</li>`).join('');
  const fp = (ai.false_positive_candidates || []).map((item) => `<li><span class="mono">${esc(item.finding_id)}</span>: ${esc(item.reason)} <span class="muted">— ${esc(item.recommendation)}</span></li>`).join('');
  const outcomes = (ai.validation_outcomes || []).map((item) => [
    `<span class="mono">${esc(item.finding)}</span>`,
    badgeStatus(item.result),
    esc(item.reason),
  ]);
  const evaluation = ai.evaluation || {};

  return `
    <div class="card">
      <div class="card-head"><div><h2>${esc(t('ai_title'))}</h2><div class="card-sub">${esc(t('ai_mode', { mode: ai.mode }))}</div></div>
        ${evaluation.confirmed !== undefined ? `<span class="chip">${esc(t('ai_after', { c: Number(evaluation.confirmed), s: Number(evaluation.suspected) }))}</span>` : ''}</div>
      <div class="analysis-body">${md(ai.narrative || '') || `<p class="muted">${esc(t('ai_no_text'))}</p>`}</div>
    </div>
    <div class="grid c2">
      <div class="card"><h2>${esc(t('ai_hypotheses'))}</h2>${hypotheses || `<div class="empty">${esc(t('ai_no_hypotheses'))}</div>`}</div>
      <div class="card"><h2>${esc(t('ai_contradictions'))}</h2><div class="prose"><ul>${contradictions || `<li>${esc(t('ai_no_contradictions'))}</li>`}</ul></div></div>
    </div>
    <div class="card"><h2>${esc(t('ai_fp'))}</h2><div class="prose"><ul>${fp || `<li>${esc(t('ai_no_fp'))}</li>`}</ul></div></div>
    <div class="card"><h2>${esc(t('ai_outcomes'))}</h2>${outcomes.length ? table([t('th_finding'), t('th_status'), t('th_reason')], outcomes) : `<div class="empty">${esc(t('ai_no_outcomes'))}</div>`}</div>`;
}

/* ------------------------------------------------------------------ logs */
function logsTab(events, running) {
  return `<div class="card">
    <div class="card-head"><div><h2>${esc(t('logs_title'))}</h2><div class="card-sub">${esc(t('logs_count', { n: events.length }))}${running ? esc(t('logs_live')) : ''}</div></div></div>
    <div class="log-list" id="live-log">${events.map(logLine).join('') || `<div class="empty">${esc(t('logs_empty'))}</div>`}</div>
  </div>`;
}

function logLine(event) {
  const level = event.level || 'info';
  return `<div class="log-line ${esc(level)}">
    <time>${esc(fmtTime(event.ts))}</time>
    <span class="stage">${esc(event.stage)}</span>
    <span class="msg">${esc(event.message)}</span>
  </div>`;
}

/* ---------------------------------------------------------------- report */
function reportTab(record) {
  const id = encodeURIComponent(record.id);
  const base = `/api/assessments/${id}/report`;
  const auditRows = (state.scan.audit || []).slice(0, 60).map((entry) => [
    esc(fmtDate(entry.ts)),
    `<span class="mono">${esc(entry.action)}</span>`,
    esc(entry.actor),
    esc(entry.detail),
  ]);
  return `
    <div class="card">
      <h2>${esc(t('report_title'))}</h2>
      <p class="muted small">${esc(t('report_note'))}</p>
      <div class="btn-row">
        <a class="btn primary" href="${base}/html" download>HTML</a>
        <a class="btn" href="${base}/json" download>JSON</a>
        <a class="btn" href="${base}/csv" download>CSV</a>
        <a class="btn" href="${base}/pdf" download>PDF</a>
        <a class="btn ghost" href="${base}/html?inline=1" target="_blank" rel="noopener">${esc(t('view_html'))}</a>
      </div>
    </div>
    <div class="card">
      <h2>${esc(t('audit_title'))}</h2>
      <p class="muted small">${esc(t('audit_note2'))}</p>
      ${table([t('th_time'), t('th_action2'), t('th_actor'), t('th_detail')], auditRows)}
    </div>`;
}

/* ------------------------------------------------------------------ live */
function appendLive(event) {
  const container = document.getElementById('live-log');
  if (!container) return;
  if (container.querySelector('.empty')) container.innerHTML = '';
  container.insertAdjacentHTML('beforeend', logLine(event));
  container.scrollTop = container.scrollHeight;
}

function startLive(id, token) {
  const record = state.scan.record;
  if (!['queued', 'running'].includes(record.status)) return;
  const lastId = state.scan.events.length ? state.scan.events[state.scan.events.length - 1].id : 0;
  const source = new EventSource(`/api/assessments/${encodeURIComponent(id)}/stream?after=${lastId}`);
  state.stream = source;

  source.onmessage = (message) => {
    try {
      const event = JSON.parse(message.data);
      state.scan.events.push(event);
      appendLive(event);
    } catch (error) { /* ignore malformed event */ }
  };

  source.addEventListener('end', async () => {
    source.close();
    state.stream = null;
    if (token === state.token) await refreshScan(id, token);
  });

  source.onerror = () => {
    source.close();
    state.stream = null;
  };

  const timer = setInterval(async () => {
    try {
      const fresh = await api('/assessments/' + encodeURIComponent(id));
      if (token !== state.token) return;
      const bar = document.getElementById('progress-bar');
      const text = document.getElementById('progress-text');
      if (bar) bar.style.width = `${Number(fresh.progress) || 0}%`;
      if (text) text.textContent = t('phase_text', { phase: fresh.phase || fresh.status, pct: Number(fresh.progress) || 0 });
      if (TERMINAL.includes(fresh.status)) {
        clearInterval(timer);
        source.close();
        state.stream = null;
        await refreshScan(id, token);
      }
    } catch (error) { /* keep polling */ }
  }, 3000);

  state.timers.push(() => { clearInterval(timer); source.close(); });
}

async function refreshScan(id, token) {
  if (token !== state.token) return;
  try {
    const [record, findingsData, surfaceData, eventsData, auditData] = await Promise.all([
      api('/assessments/' + encodeURIComponent(id)),
      api(`/assessments/${encodeURIComponent(id)}/findings`),
      api(`/assessments/${encodeURIComponent(id)}/surface`),
      api(`/assessments/${encodeURIComponent(id)}/events`),
      api(`/assessments/${encodeURIComponent(id)}/audit`),
    ]);
    if (token !== state.token) return;
    state.scan.record = record;
    state.scan.findings = findingsData.findings || [];
    state.scan.surface = surfaceData || { nodes: [], edges: [] };
    state.scan.events = eventsData.events || [];
    state.scan.audit = auditData.entries || [];
    state.scan.remediation = null;
    renderScanBody();
    if (record.status === 'completed') toast(t('completed_toast'), 'ok');
    else if (record.status === 'failed') toast(t('failed_toast', { err: record.error || '' }), 'error');
  } catch (error) { /* ignore refresh errors */ }
}

/* ----------------------------------------------------------------- intel */
async function renderIntel() {
  setTitle(t('intel_title'), t('intel_sub'));
  view.innerHTML = `<div class="loading">${esc(t('loading_intel'))}</div>`;
  try {
    const local = await api('/intel/local');
    const status = local.status || {};
    const rows = (local.entries || []).map((entry) => [
      `<span class="mono">${esc(entry.cve)}</span>`,
      esc(entry.name),
      entry.cvss === null || entry.cvss === undefined ? '—' : esc(entry.cvss),
      entry.kev ? '<span class="badge critical">KEV</span>' : '—',
      esc(entry.published || '—'),
      esc(entry.fixed || '—'),
      `<a class="ltr" href="${esc(entry.url)}" target="_blank" rel="noopener">${esc(entry.url)}</a>`,
    ]);
    const staleBanner = status.stale
      ? `<div class="banner danger">${esc(t('intel_stale', { days: Number(status.age_days) || 0 }))}</div>` : '';
    view.innerHTML = `
      <div class="banner info">${esc(t('intel_banner', { updated: local.updated || '—' }))}</div>
      ${staleBanner}
      <p class="muted small">${esc(t('intel_kev_note'))}</p>
      <div class="card">
        <h2>${esc(t('cve_search_title'))}</h2>
        <div class="btn-row">
          <input id="cve-input" class="ltr" style="max-width:320px" placeholder="CVE-2022-21661">
          <button class="btn primary" id="cve-lookup">${esc(t('cve_search_btn'))}</button>
        </div>
        <div id="cve-result" style="margin-top:14px"></div>
      </div>
      <div class="card"><h2>${esc(t('local_db'))}</h2>${table(['CVE', t('th_product'), 'CVSS', t('th_kev'), t('th_published'), t('th_fixed'), t('th_source')], rows)}</div>`;

    document.getElementById('cve-lookup').addEventListener('click', async () => {
      const cve = document.getElementById('cve-input').value.trim();
      const box = document.getElementById('cve-result');
      if (!cve) { toast(t('cve_need'), 'error'); return; }
      box.innerHTML = `<div class="muted small">${esc(t('searching'))}</div>`;
      try {
        const data = await api('/intel/cve/' + encodeURIComponent(cve));
        box.innerHTML = `<div class="card" style="margin:0">
          <h3>${esc(data.cve)}</h3>
          <div class="kv">
            <div><span>CVSS</span><b>${data.cvss === null ? '—' : esc(data.cvss)}</b></div>
            <div><span>Vector</span><b>${esc(data.cvss_vector || '—')}</b></div>
            <div><span>${esc(t('th_published'))}</span><b>${esc(data.published || '—')}</b></div>
            <div><span>${esc(t('th_source'))}</span><b>${esc(data.source || '—')}${data.offline_subset ? esc(t('intel_local_tag')) : ''}</b></div>
          </div>
          <p>${esc(data.summary || '')}</p>
          ${data.fixed ? `<p class="muted small">${esc(t('fixed_line', { v: data.fixed }))}</p>` : ''}
        </div>`;
      } catch (error) {
        box.innerHTML = `<div class="banner danger">${esc(error.message)}</div>`;
      }
    });
  } catch (error) {
    view.innerHTML = errorBlock(error.message);
  }
}

/* ------------------------------------------------------------------ help */
function renderHelp() {
  setTitle(t('help_title'), t('help_sub'));
  const rules = t('rules').map((item) => `<li>${esc(item)}</li>`).join('');
  const how = t('how').map((item) => `<li>${item}</li>`).join('');
  const limits = t('limits').map((item) => `<li>${esc(item)}</li>`).join('');
  view.innerHTML = `
    <div class="grid c2">
      <div class="card">
        <h2>${esc(t('help_rules'))}</h2>
        <div class="prose"><ul>${rules}</ul></div>
      </div>
      <div class="card">
        <h2>${esc(t('help_how'))}</h2>
        <div class="prose"><ul>${how}</ul></div>
      </div>
      <div class="card">
        <h2>${esc(t('help_limits'))}</h2>
        <div class="prose"><ul>${limits}</ul></div>
      </div>
      <div class="card">
        <h2>${esc(t('help_windows'))}</h2>
        <p class="muted small">${esc(t('help_from_folder'))}</p>
        <pre class="evidence">install.bat
start.bat
:: http://127.0.0.1:8000
.venv\\Scripts\\python -m pytest -q</pre>
        <p class="muted small">${esc(t('help_windows_note'))}</p>
      </div>
    </div>`;
}

/* ------------------------------------------------------------------ boot */
async function boot() {
  window.addEventListener('hashchange', route);
  document.getElementById('lang-toggle').addEventListener('click', () => {
    setLang(state.lang === 'ar' ? 'en' : 'ar');
  });
  document.getElementById('mode-toggle').addEventListener('click', () => {
    setMode(state.mode === 'simple' ? 'technical' : 'simple');
  });
  applyChrome();
  const service = document.getElementById('service-state');
  try {
    await api('/health');
    service.dataset.connected = '1';
    service.textContent = t('connected');
  } catch (error) {
    service.dataset.connected = '0';
    service.textContent = t('disconnected');
    service.className = 'pill bad';
  }
  route();
}

boot();