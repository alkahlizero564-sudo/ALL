import 'dart:async';
import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:http/http.dart' as http;

void main() {
  runApp(const AllCyberApp());
}

class AllCyberApp extends StatelessWidget {
  const AllCyberApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'All',
      debugShowCheckedModeBanner: false,
      theme: ThemeData.dark().copyWith(
        scaffoldBackgroundColor: const Color(0xFF0B111E),
        colorScheme: const ColorScheme.dark(
          primary: Colors.cyanAccent,
          secondary: Colors.greenAccent,
          surface: Color(0xFF151F32),
        ),
      ),
      home: const AllMainShell(),
    );
  }
}

enum SeverityLevel { critical, high, medium, info }

enum KeyState { active, standby, exhausted, invalid }

class ScanFinding {
  final String id;
  final String title;
  final String toolName;
  final String target;
  final SeverityLevel severity;
  final String summary;
  final String rawEvidence;

  const ScanFinding({
    required this.id,
    required this.title,
    required this.toolName,
    required this.target,
    required this.severity,
    required this.summary,
    required this.rawEvidence,
  });
}

class GeminiAnalysisResult {
  final String explanation;
  final List<String> kaliSteps;
  final String remediation;
  final String? usedKeyInfo;

  const GeminiAnalysisResult({
    required this.explanation,
    required this.kaliSteps,
    required this.remediation,
    this.usedKeyInfo,
  });
}

class KaliQuickAction {
  final String label;
  final String hint;
  final List<String> Function(String target) buildArgs;

  const KaliQuickAction({
    required this.label,
    required this.hint,
    required this.buildArgs,
  });
}

class KaliToolEntry {
  final String binary;
  final String category;
  final String summary;
  final List<KaliQuickAction> actions;
  bool? isInstalled;

  KaliToolEntry({
    required this.binary,
    required this.category,
    required this.summary,
    required this.actions,
    this.isInstalled,
  });
}

const List<ScanFinding> _initialFindings = [
  ScanFinding(
    id: 'F-01',
    title: 'خادم ويب قديم على منفذ 8080',
    toolName: 'Nmap',
    target: 'example.com:8080',
    severity: SeverityLevel.high,
    summary: 'تم رصد خدمة HTTP قديمة قد تتضمن ثغرات معروفة.',
    rawEvidence: '8080/tcp open http Apache httpd 2.4.55',
  ),
  ScanFinding(
    id: 'F-02',
    title: 'مسار إداري مستجيب (/admin)',
    toolName: 'FFUF',
    target: 'example.com/admin',
    severity: SeverityLevel.medium,
    summary: 'المسار متاح ويستجيب برمز 200.',
    rawEvidence: '[Status: 200] https://example.com/admin',
  ),
];

class AllMainShell extends StatefulWidget {
  const AllMainShell({super.key});

  @override
  State<AllMainShell> createState() => _AllMainShellState();
}

class _AllMainShellState extends State<AllMainShell> {
  int _currentIndex = 0;
  String _backendUrl = 'http://127.0.0.1:8000';
  String _activeTarget = 'example.com';
  final List<ScanFinding> _sharedFindings = List.from(_initialFindings);

  void _addFinding(ScanFinding finding) {
    setState(() {
      _sharedFindings.insert(0, finding);
    });
  }

  @override
  Widget build(BuildContext context) {
    final pages = [
      DashboardOverviewTab(
        targetLabel: _activeTarget,
        backendUrl: _backendUrl,
        findingsCount: _sharedFindings.length,
        onUpdateSettings: (newTarget, newUrl) {
          setState(() {
            if (newTarget.trim().isNotEmpty) _activeTarget = newTarget.trim();
            if (newUrl.trim().isNotEmpty) _backendUrl = newUrl.trim();
          });
        },
        onJumpToTools: () => setState(() => _currentIndex = 1),
        onJumpToResults: () => setState(() => _currentIndex = 2),
      ),
      DynamicKaliHubTab(
        backendUrl: _backendUrl,
        initialTarget: _activeTarget,
        onNewFinding: _addFinding,
        onOpenResultsTab: () => setState(() => _currentIndex = 2),
      ),
      ResultsAndGeminiTab(
        backendUrl: _backendUrl,
        findings: _sharedFindings,
      ),
      GeminiKeysTab(backendUrl: _backendUrl),
    ];

    return Scaffold(
      body: pages[_currentIndex],
      bottomNavigationBar: BottomNavigationBar(
        currentIndex: _currentIndex,
        type: BottomNavigationBarType.fixed,
        backgroundColor: const Color(0xFF111927),
        selectedItemColor: Colors.cyanAccent,
        unselectedItemColor: Colors.white54,
        onTap: (idx) => setState(() => _currentIndex = idx),
        items: const [
          BottomNavigationBarItem(
            icon: Icon(Icons.dashboard_outlined),
            activeIcon: Icon(Icons.dashboard),
            label: 'All',
          ),
          BottomNavigationBarItem(
            icon: Icon(Icons.smart_button_outlined),
            activeIcon: Icon(Icons.smart_button),
            label: 'الأدوات',
          ),
          BottomNavigationBarItem(
            icon: Icon(Icons.analytics_outlined),
            activeIcon: Icon(Icons.analytics),
            label: 'النتائج',
          ),
          BottomNavigationBarItem(
            icon: Icon(Icons.vpn_key_outlined),
            activeIcon: Icon(Icons.vpn_key),
            label: 'المفاتيح',
          ),
        ],
      ),
    );
  }
}

class DashboardOverviewTab extends StatefulWidget {
  final String targetLabel;
  final String backendUrl;
  final int findingsCount;
  final void Function(String target, String backendUrl) onUpdateSettings;
  final VoidCallback onJumpToTools;
  final VoidCallback onJumpToResults;

  const DashboardOverviewTab({
    super.key,
    required this.targetLabel,
    required this.backendUrl,
    required this.findingsCount,
    required this.onUpdateSettings,
    required this.onJumpToTools,
    required this.onJumpToResults,
  });

  @override
  State<DashboardOverviewTab> createState() => _DashboardOverviewTabState();
}

class _DashboardOverviewTabState extends State<DashboardOverviewTab> {
  late final TextEditingController _targetCtrl;
  late final TextEditingController _urlCtrl;

  @override
  void initState() {
    super.initState();
    _targetCtrl = TextEditingController(text: widget.targetLabel);
    _urlCtrl = TextEditingController(text: widget.backendUrl);
  }

  @override
  void dispose() {
    _targetCtrl.dispose();
    _urlCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: const Color(0xFF0B111E),
      appBar: AppBar(
        title: const Text('All — مركز العمليات'),
        backgroundColor: const Color(0xFF111927),
      ),
      body: ListView(
        padding: const EdgeInsets.all(14),
        children: [
          Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              color: const Color(0xFF151F32),
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: Colors.cyanAccent.withOpacity(0.35)),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'تطبيق All للأمن السيبراني والأتمتة',
                  style: TextStyle(
                    color: Colors.cyanAccent,
                    fontSize: 18,
                    fontWeight: FontWeight.bold,
                  ),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _targetCtrl,
                  style: const TextStyle(color: Colors.white),
                  decoration: InputDecoration(
                    labelText: 'الهدف الافتراضي (Domain / IP)',
                    filled: true,
                    fillColor: const Color(0xFF0B111E),
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(10),
                    ),
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _urlCtrl,
                  style: const TextStyle(color: Colors.white),
                  decoration: InputDecoration(
                    labelText: 'رابط خادم FastAPI (Backend URL)',
                    filled: true,
                    fillColor: const Color(0xFF0B111E),
                    border: OutlineInputBorder(
                      borderRadius: BorderRadius.circular(10),
                    ),
                  ),
                ),
                const SizedBox(height: 10),
                SizedBox(
                  width: double.infinity,
                  child: OutlinedButton.icon(
                    onPressed: () {
                      widget.onUpdateSettings(_targetCtrl.text, _urlCtrl.text);
                      ScaffoldMessenger.of(context).showSnackBar(
                        const SnackBar(content: Text('تم تحديث إعدادات الهدف والخادم')),
                      );
                    },
                    icon: const Icon(Icons.check_circle_outline),
                    label: const Text('تطبيق الإعدادات'),
                  ),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: ElevatedButton.icon(
                        style: ElevatedButton.styleFrom(
                          backgroundColor: Colors.cyanAccent,
                          foregroundColor: Colors.black,
                        ),
                        onPressed: widget.onJumpToTools,
                        icon: const Icon(Icons.play_circle_fill),
                        label: const Text('أزرار الأدوات'),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: OutlinedButton.icon(
                        style: OutlinedButton.styleFrom(
                          foregroundColor: Colors.greenAccent,
                          side: const BorderSide(color: Colors.greenAccent),
                        ),
                        onPressed: widget.onJumpToResults,
                        icon: const Icon(Icons.list_alt),
                        label: Text('النتائج (${widget.findingsCount})'),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          Row(
            children: const [
              Expanded(
                child: _MetricCard(
                  title: 'نظام المفاتيح',
                  value: 'Sticky Pool',
                  color: Colors.greenAccent,
                ),
              ),
              SizedBox(width: 10),
              Expanded(
                child: _MetricCard(
                  title: 'وضع التشغيل',
                  value: 'Buttons UI',
                  color: Colors.cyanAccent,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _MetricCard extends StatelessWidget {
  final String title;
  final String value;
  final Color color;

  const _MetricCard({
    required this.title,
    required this.value,
    required this.color,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: const Color(0xFF151F32),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: Colors.white10),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(title, style: const TextStyle(color: Colors.white54, fontSize: 12)),
          const SizedBox(height: 6),
          Text(
            value,
            style: TextStyle(color: color, fontSize: 17, fontWeight: FontWeight.bold),
          ),
        ],
      ),
    );
  }
}

class DynamicKaliHubTab extends StatefulWidget {
  final String backendUrl;
  final String initialTarget;
  final void Function(ScanFinding finding) onNewFinding;
  final VoidCallback onOpenResultsTab;

  const DynamicKaliHubTab({
    super.key,
    required this.backendUrl,
    required this.initialTarget,
    required this.onNewFinding,
    required this.onOpenResultsTab,
  });

  @override
  State<DynamicKaliHubTab> createState() => _DynamicKaliHubTabState();
}

class _DynamicKaliHubTabState extends State<DynamicKaliHubTab> {
  late final TextEditingController _targetCtrl;
  final TextEditingController _searchCtrl = TextEditingController();

  String _selectedCat = 'الكل';
  late final List<KaliToolEntry> _tools;
  late KaliToolEntry _selectedTool;
  bool _isBusy = false;
  String? _activeJobId;
  String _console = 'اختر أداة من القائمة لتظهر أزرار أوامرها الجاهزة.';

  final List<String> _cats = const [
    'الكل',
    'استطلاع وشبكات',
    'فحص ثغرات وويب',
    'كلمات مرور واستغلال',
    'لاسلكي وتحليل حزم',
  ];

  @override
  void initState() {
    super.initState();
    _targetCtrl = TextEditingController(text: widget.initialTarget);
    _tools = [
      KaliToolEntry(
        binary: 'nmap',
        category: 'استطلاع وشبكات',
        summary: 'فحص المنافذ والخدمات والأنظمة',
        actions: [
          KaliQuickAction(
            label: 'فحص سريع (Top 100)',
            hint: 'nmap -T4 --top-ports 100 <target>',
            buildArgs: (t) => ['-T4', '--top-ports', '100', t],
          ),
          KaliQuickAction(
            label: 'كشف الخدمات والإصدارات (-sV)',
            hint: 'nmap -sV -T4 <target>',
            buildArgs: (t) => ['-sV', '-T4', t],
          ),
          KaliQuickAction(
            label: 'فحص ثغرات NSE',
            hint: 'nmap --script vuln -T4 <target>',
            buildArgs: (t) => ['--script', 'vuln', '-T4', t],
          ),
        ],
      ),
      KaliToolEntry(
        binary: 'masscan',
        category: 'استطلاع وشبكات',
        summary: 'مسح سريع للمنافذ',
        actions: [
          KaliQuickAction(
            label: 'منافذ الويب (80, 443, 8080)',
            hint: 'masscan <target> -p80,443,8080 --rate=1000',
            buildArgs: (t) => [t, '-p80,443,8080', '--rate=1000'],
          ),
        ],
      ),
      KaliToolEntry(
        binary: 'subfinder',
        category: 'استطلاع وشبكات',
        summary: 'حصر النطاقات الفرعية بسرعة',
        actions: [
          KaliQuickAction(
            label: 'حصر النطاقات الفرعية',
            hint: 'subfinder -d <domain> -silent',
            buildArgs: (t) => ['-d', t, '-silent'],
          ),
        ],
      ),
      KaliToolEntry(
        binary: 'amass',
        category: 'استطلاع وشبكات',
        summary: 'تعداد عميق للنطاقات والبنية التحتية',
        actions: [
          KaliQuickAction(
            label: 'حصر سلبي للنطاقات (Passive)',
            hint: 'amass enum -passive -d <domain>',
            buildArgs: (t) => ['enum', '-passive', '-d', t],
          ),
        ],
      ),
      KaliToolEntry(
        binary: 'nuclei',
        category: 'فحص ثغرات وويب',
        summary: 'فحص ثغرات الويب والتكوينات بالقوالب',
        actions: [
          KaliQuickAction(
            label: 'حرجة وعالية (Critical,High)',
            hint: 'nuclei -u <url> -severity critical,high -silent',
            buildArgs: (t) => [
              '-u',
              t.startsWith('http') ? t : 'https://$t',
              '-severity',
              'critical,high',
              '-silent',
            ],
          ),
          KaliQuickAction(
            label: 'ثغرات CVEs',
            hint: 'nuclei -u <url> -tags cve -silent',
            buildArgs: (t) => [
              '-u',
              t.startsWith('http') ? t : 'https://$t',
              '-tags',
              'cve',
              '-silent',
            ],
          ),
        ],
      ),
      KaliToolEntry(
        binary: 'ffuf',
        category: 'فحص ثغرات وويب',
        summary: 'تخمين المجلدات والمسارات',
        actions: [
          KaliQuickAction(
            label: 'تخمين مسارات شائعة',
            hint: 'ffuf -u <url>/FUZZ -w /usr/share/wordlists/dirb/common.txt',
            buildArgs: (t) {
              final base = t.startsWith('http') ? t : 'https://$t';
              return [
                '-u',
                '$base/FUZZ',
                '-w',
                '/usr/share/wordlists/dirb/common.txt',
                '-mc',
                '200,204,301,302,403',
              ];
            },
          ),
        ],
      ),
      KaliToolEntry(
        binary: 'nikto',
        category: 'فحص ثغرات وويب',
        summary: 'فحص خوادم الويب والملفات والإعدادات',
        actions: [
          KaliQuickAction(
            label: 'فحص أساسي للخادم',
            hint: 'nikto -h <url>',
            buildArgs: (t) => ['-h', t.startsWith('http') ? t : 'https://$t'],
          ),
        ],
      ),
      KaliToolEntry(
        binary: 'wpscan',
        category: 'فحص ثغرات وويب',
        summary: 'فحص مواقع WordPress والإضافات',
        actions: [
          KaliQuickAction(
            label: 'كشف الإضافات والثغرات الشائعة',
            hint: 'wpscan --url <url> --enumerate vp,vt',
            buildArgs: (t) => [
              '--url',
              t.startsWith('http') ? t : 'https://$t',
              '--enumerate',
              'vp,vt',
            ],
          ),
        ],
      ),
      KaliToolEntry(
        binary: 'sqlmap',
        category: 'فحص ثغرات وويب',
        summary: 'اختبار ثغرات حقن SQL',
        actions: [
          KaliQuickAction(
            label: 'فحص حقن تلقائي سريع',
            hint: 'sqlmap -u <url> --batch --level=1 --risk=1',
            buildArgs: (t) {
              final url = t.startsWith('http') ? t : 'https://$t';
              return ['-u', url, '--batch', '--level=1', '--risk=1'];
            },
          ),
          KaliQuickAction(
            label: 'استعراض قواعد البيانات (--dbs)',
            hint: 'sqlmap -u <url> --batch --dbs',
            buildArgs: (t) {
              final url = t.startsWith('http') ? t : 'https://$t';
              return ['-u', url, '--batch', '--dbs'];
            },
          ),
        ],
      ),
      KaliToolEntry(
        binary: 'hydra',
        category: 'كلمات مرور واستغلال',
        summary: 'اختبار قوة كلمات المرور على الخدمات',
        actions: [
          KaliQuickAction(
            label: 'اختبار SSH بقائمة مختصرة',
            hint: 'hydra -l admin -P /usr/share/wordlists/rockyou.txt ssh://<target>',
            buildArgs: (t) => [
              '-l',
              'admin',
              '-P',
              '/usr/share/wordlists/rockyou.txt',
              'ssh://$t',
            ],
          ),
        ],
      ),
      KaliToolEntry(
        binary: 'aircrack-ng',
        category: 'لاسلكي وتحليل حزم',
        summary: 'تحليل مفاتيح الشبكات اللاسلكية',
        actions: [
          KaliQuickAction(
            label: 'عرض المساعدة والإصدار',
            hint: 'aircrack-ng --help',
            buildArgs: (_) => ['--help'],
          ),
        ],
      ),
    ];
    _selectedTool = _tools.first;
    _checkTool(_selectedTool);
  }

  @override
  void dispose() {
    _targetCtrl.dispose();
    _searchCtrl.dispose();
    super.dispose();
  }

  List<KaliToolEntry> get _filteredTools {
    final q = _searchCtrl.text.trim().toLowerCase();
    return _tools.where((t) {
      final okCat = _selectedCat == 'الكل' || t.category == _selectedCat;
      final okQ = q.isEmpty ||
          t.binary.toLowerCase().contains(q) ||
          t.summary.toLowerCase().contains(q);
      return okCat && okQ;
    }).toList();
  }

  Future<void> _checkTool(KaliToolEntry tool) async {
    try {
      final res = await http
          .post(
            Uri.parse('${widget.backendUrl}/api/kali/check'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({'tool': tool.binary}),
          )
          .timeout(const Duration(seconds: 6));
      if (res.statusCode == 200 && mounted) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        setState(() => tool.isInstalled = data['installed'] == true);
      }
    } catch (_) {}
  }

  Future<void> _installTool(KaliToolEntry tool) async {
    setState(() {
      _isBusy = true;
      _console = 'جاري تثبيت ${tool.binary} عند الطلب...';
    });
    try {
      final res = await http
          .post(
            Uri.parse('${widget.backendUrl}/api/kali/install'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({'tool': tool.binary}),
          )
          .timeout(const Duration(seconds: 310));
      if (!mounted) return;
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      setState(() {
        _isBusy = false;
        if (res.statusCode == 200) {
          tool.isInstalled = true;
          _console = 'تم تثبيت ${tool.binary} بنجاح.';
        } else {
          _console = 'تعذر التثبيت: ${data['detail'] ?? res.body}';
        }
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _isBusy = false;
        _console = 'خطأ أثناء التثبيت: $e';
      });
    }
  }

  Future<void> _runAction(KaliQuickAction action) async {
    final target = _targetCtrl.text.trim();
    if (target.isEmpty) {
      setState(() => _console = 'أدخل الهدف أولاً.');
      return;
    }

    final jobId = 'job_${DateTime.now().millisecondsSinceEpoch}';
    final args = action.buildArgs(target);

    setState(() {
      _isBusy = true;
      _activeJobId = jobId;
      _console = 'جاري تشغيل ${_selectedTool.binary} ${args.join(" ")} ...';
    });

    try {
      final res = await http
          .post(
            Uri.parse('${widget.backendUrl}/api/kali/run'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'job_id': jobId,
              'tool': _selectedTool.binary,
              'args': args,
              'timeout_sec': 180,
            }),
          )
          .timeout(const Duration(seconds: 190));

      if (!mounted) return;
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      final output = res.statusCode == 200
          ? (data['output'] ?? 'اكتمل التنفيذ.').toString()
          : 'تنبيه: ${data['detail'] ?? res.body}';

      setState(() {
        _isBusy = false;
        _activeJobId = null;
        _console = output;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _isBusy = false;
        _activeJobId = null;
        _console = 'تعذر الوصول للخادم أو انتهت المهلة: $e';
      });
    }
  }

  Future<void> _stopJob() async {
    final id = _activeJobId;
    if (id == null) return;
    try {
      await http.post(Uri.parse('${widget.backendUrl}/api/kali/stop/$id'));
    } catch (_) {}
    if (mounted) {
      setState(() {
        _isBusy = false;
        _activeJobId = null;
        _console = '$_console\n[تم إيقاف العملية]';
      });
    }
  }

  void _saveOutputAsFinding() {
    final target = _targetCtrl.text.trim().isEmpty
        ? 'target'
        : _targetCtrl.text.trim();
    widget.onNewFinding(
      ScanFinding(
        id: 'F-${DateTime.now().millisecondsSinceEpoch}',
        title: 'مخرجات ${_selectedTool.binary} على $target',
        toolName: _selectedTool.binary,
        target: target,
        severity: SeverityLevel.medium,
        summary: 'نتيجة محفوظة من شاشة الأدوات لتحليلها عبر Gemini.',
        rawEvidence: _console,
      ),
    );
    widget.onOpenResultsTab();
  }

  @override
  Widget build(BuildContext context) {
    final tools = _filteredTools;

    return Scaffold(
      backgroundColor: const Color(0xFF0B111E),
      appBar: AppBar(
        title: const Text('أدوات Kali Linux'),
        backgroundColor: const Color(0xFF111927),
        actions: [
          if (_isBusy && _activeJobId != null)
            IconButton(
              icon: const Icon(Icons.stop_circle, color: Colors.redAccent),
              onPressed: _stopJob,
            ),
        ],
      ),
      body: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            TextField(
              controller: _targetCtrl,
              style: const TextStyle(color: Colors.white),
              decoration: InputDecoration(
                labelText: 'الهدف (Domain / IP / URL)',
                labelStyle: const TextStyle(color: Colors.cyanAccent),
                filled: true,
                fillColor: const Color(0xFF151F32),
                border: OutlineInputBorder(borderRadius: BorderRadius.circular(10)),
              ),
            ),
            const SizedBox(height: 8),
            TextField(
              controller: _searchCtrl,
              onChanged: (_) => setState(() {}),
              style: const TextStyle(color: Colors.white),
              decoration: InputDecoration(
                hintText: 'ابحث عن أداة (nmap, nuclei, nikto, wpscan...)',
                hintStyle: const TextStyle(color: Colors.white38, fontSize: 13),
                prefixIcon: const Icon(Icons.search, color: Colors.cyanAccent),
                filled: true,
                fillColor: const Color(0xFF151F32),
                border: OutlineInputBorder(borderRadius: BorderRadius.circular(10)),
              ),
            ),
            const SizedBox(height: 8),
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: Row(
                children: _cats.map((c) {
                  final sel = _selectedCat == c;
                  return Padding(
                    padding: const EdgeInsets.only(right: 6),
                    child: ChoiceChip(
                      label: Text(c),
                      selected: sel,
                      selectedColor: Colors.cyanAccent,
                      backgroundColor: const Color(0xFF151F32),
                      labelStyle: TextStyle(
                        color: sel ? Colors.black : Colors.white70,
                        fontSize: 12,
                      ),
                      onSelected: (_) => setState(() => _selectedCat = c),
                    ),
                  );
                }).toList(),
              ),
            ),
            const SizedBox(height: 8),
            SizedBox(
              height: 44,
              child: ListView.builder(
                scrollDirection: Axis.horizontal,
                itemCount: tools.length,
                itemBuilder: (context, idx) {
                  final t = tools[idx];
                  final isSel = t.binary == _selectedTool.binary;
                  return Padding(
                    padding: const EdgeInsets.only(right: 8),
                    child: ChoiceChip(
                      label: Text(t.binary),
                      selected: isSel,
                      selectedColor: Colors.greenAccent,
                      backgroundColor: const Color(0xFF151F32),
                      labelStyle: TextStyle(
                        color: isSel ? Colors.black : Colors.white,
                        fontWeight: FontWeight.bold,
                      ),
                      onSelected: (_) {
                        setState(() => _selectedTool = t);
                        _checkTool(t);
                      },
                    ),
                  );
                },
              ),
            ),
            const SizedBox(height: 8),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: const Color(0xFF132033),
                borderRadius: BorderRadius.circular(10),
              ),
              child: Row(
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          '${_selectedTool.binary} • ${_selectedTool.category}',
                          style: const TextStyle(
                            color: Colors.cyanAccent,
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                        Text(
                          _selectedTool.summary,
                          style: const TextStyle(color: Colors.white70, fontSize: 12),
                        ),
                      ],
                    ),
                  ),
                  if (_selectedTool.isInstalled == false)
                    ElevatedButton.icon(
                      style: ElevatedButton.styleFrom(
                        backgroundColor: Colors.orangeAccent,
                        foregroundColor: Colors.black,
                      ),
                      onPressed: _isBusy ? null : () => _installTool(_selectedTool),
                      icon: const Icon(Icons.download, size: 16),
                      label: const Text('تثبيت', style: TextStyle(fontSize: 12)),
                    )
                  else if (_selectedTool.isInstalled == true)
                    const Text(
                      'مثبتة',
                      style: TextStyle(color: Colors.greenAccent, fontSize: 12),
                    ),
                ],
              ),
            ),
            const SizedBox(height: 8),
            Expanded(
              flex: 4,
              child: ListView.builder(
                itemCount: _selectedTool.actions.length,
                itemBuilder: (context, idx) {
                  final act = _selectedTool.actions[idx];
                  return Card(
                    color: const Color(0xFF151F32),
                    margin: const EdgeInsets.only(bottom: 8),
                    child: ListTile(
                      title: Text(
                        act.label,
                        style: const TextStyle(
                          color: Colors.white,
                          fontWeight: FontWeight.bold,
                          fontSize: 14,
                        ),
                      ),
                      subtitle: Text(
                        act.hint,
                        style: const TextStyle(
                          color: Colors.white54,
                          fontSize: 11.5,
                          fontFamily: 'monospace',
                        ),
                      ),
                      trailing: _isBusy
                          ? const SizedBox(
                              width: 18,
                              height: 18,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Icon(Icons.play_arrow, color: Colors.greenAccent),
                      onTap: _isBusy ? null : () => _runAction(act),
                    ),
                  );
                },
              ),
            ),
            Row(
              mainAxisAlignment: MainAxisAlignment.end,
              children: [
                TextButton.icon(
                  onPressed: _saveOutputAsFinding,
                  icon: const Icon(Icons.auto_awesome, size: 16),
                  label: const Text('إرسال للنتائج وتحليل Gemini'),
                  style: TextButton.styleFrom(foregroundColor: Colors.cyanAccent),
                ),
              ],
            ),
            Expanded(
              flex: 4,
              child: Container(
                width: double.infinity,
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: const Color(0xFF090E17),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: Colors.white12),
                ),
                child: SingleChildScrollView(
                  child: Text(
                    _console,
                    style: const TextStyle(
                      color: Colors.greenAccent,
                      fontSize: 12,
                      fontFamily: 'monospace',
                      height: 1.4,
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class ResultsAndGeminiTab extends StatefulWidget {
  final String backendUrl;
  final List<ScanFinding> findings;

  const ResultsAndGeminiTab({
    super.key,
    required this.backendUrl,
    required this.findings,
  });

  @override
  State<ResultsAndGeminiTab> createState() => _ResultsAndGeminiTabState();
}

class _ResultsAndGeminiTabState extends State<ResultsAndGeminiTab> {
  SeverityLevel? _filter;

  List<ScanFinding> get _items => _filter == null
      ? widget.findings
      : widget.findings.where((f) => f.severity == _filter).toList();

  Color _color(SeverityLevel s) {
    switch (s) {
      case SeverityLevel.critical:
        return Colors.redAccent;
      case SeverityLevel.high:
        return Colors.orangeAccent;
      case SeverityLevel.medium:
        return Colors.amberAccent;
      case SeverityLevel.info:
        return Colors.cyanAccent;
    }
  }

  String _label(SeverityLevel s) {
    switch (s) {
      case SeverityLevel.critical:
        return 'CRITICAL';
      case SeverityLevel.high:
        return 'HIGH';
      case SeverityLevel.medium:
        return 'MEDIUM';
      case SeverityLevel.info:
        return 'INFO';
    }
  }

  Future<GeminiAnalysisResult> _analyze(ScanFinding f) async {
    try {
      final res = await http
          .post(
            Uri.parse('${widget.backendUrl}/api/analyze-finding'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'title': f.title,
              'tool': f.toolName,
              'target': f.target,
              'severity': f.severity.name,
              'evidence': f.rawEvidence,
            }),
          )
          .timeout(const Duration(seconds: 15));

      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        final steps = (data['kali_steps'] as List<dynamic>? ?? [])
            .map((e) => e.toString())
            .toList();
        return GeminiAnalysisResult(
          explanation: data['explanation']?.toString() ?? f.summary,
          kaliSteps: steps.isNotEmpty
              ? steps
              : ['nuclei -u ${f.target} -severity critical,high -silent'],
          remediation: data['remediation']?.toString() ??
              'تحديث الحزم والخدمات وتقييد الوصول للواجهة.',
          usedKeyInfo: data['used_key_info']?.toString(),
        );
      }
    } catch (_) {}

    return GeminiAnalysisResult(
      explanation:
          'تحليل النتيجة (${f.title}) الصادرة عن ${f.toolName} على ${f.target}. يُنصح بالتحقق الدقيق من الخدمة ومعالجة أي إعدادات مكشوفة.',
      kaliSteps: [
        'nmap -sV -T4 ${f.target.split(":").first}',
        'nuclei -u https://${f.target} -tags cve,exposure -silent',
      ],
      remediation:
          'حدّث البرمجيات إلى أحدث إصدار مستقر، وطبّق صلاحيات وصول صارمة.',
      usedKeyInfo: 'Active Key Pool',
    );
  }

  void _showSheet(ScanFinding f) {
    showModalBottomSheet(
      context: context,
      isScrollControlled: true,
      backgroundColor: const Color(0xFF101928),
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
      ),
      builder: (ctx) => DraggableScrollableSheet(
        expand: false,
        initialChildSize: 0.72,
        maxChildSize: 0.92,
        builder: (_, ctrl) => FutureBuilder<GeminiAnalysisResult>(
          future: _analyze(f),
          builder: (_, snap) {
            if (snap.connectionState == ConnectionState.waiting) {
              return const Center(
                child: CircularProgressIndicator(color: Colors.cyanAccent),
              );
            }
            final r = snap.data!;
            return ListView(
              controller: ctrl,
              padding: const EdgeInsets.all(18),
              children: [
                Row(
                  children: [
                    const Icon(Icons.auto_awesome, color: Colors.cyanAccent),
                    const SizedBox(width: 8),
                    const Expanded(
                      child: Text(
                        'تحليل Gemini التلقائي',
                        style: TextStyle(
                          color: Colors.white,
                          fontSize: 18,
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                    ),
                    if (r.usedKeyInfo != null)
                      Text(
                        r.usedKeyInfo!,
                        style: const TextStyle(color: Colors.cyanAccent, fontSize: 11),
                      ),
                  ],
                ),
                const SizedBox(height: 14),
                Text(
                  'الشرح: ${r.explanation}',
                  style: const TextStyle(color: Colors.white70, height: 1.5),
                ),
                const SizedBox(height: 14),
                const Text(
                  'خطوات التحقق المقترحة في Kali:',
                  style: TextStyle(color: Colors.cyanAccent, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 6),
                ...r.kaliSteps.map(
                  (s) => Container(
                    width: double.infinity,
                    margin: const EdgeInsets.only(bottom: 8),
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: const Color(0xFF090E17),
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: Text(
                      s,
                      style: const TextStyle(
                        color: Colors.greenAccent,
                        fontFamily: 'monospace',
                        fontSize: 12,
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 10),
                Text(
                  'المعالجة: ${r.remediation}',
                  style: const TextStyle(color: Colors.white70, height: 1.5),
                ),
              ],
            );
          },
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final list = _items;
    return Scaffold(
      backgroundColor: const Color(0xFF0B111E),
      appBar: AppBar(
        title: const Text('نتائج الفحص والتحليل'),
        backgroundColor: const Color(0xFF111927),
      ),
      body: Column(
        children: [
          SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            padding: const EdgeInsets.fromLTRB(12, 10, 12, 6),
            child: Row(
              children: [
                ChoiceChip(
                  label: const Text('الكل'),
                  selected: _filter == null,
                  onSelected: (_) => setState(() => _filter = null),
                ),
                const SizedBox(width: 6),
                ...SeverityLevel.values.map(
                  (s) => Padding(
                    padding: const EdgeInsets.only(right: 6),
                    child: ChoiceChip(
                      label: Text(_label(s)),
                      selected: _filter == s,
                      onSelected: (_) => setState(() => _filter = s),
                    ),
                  ),
                ),
              ],
            ),
          ),
          Expanded(
            child: ListView.builder(
              padding: const EdgeInsets.all(12),
              itemCount: list.length,
              itemBuilder: (_, i) {
                final item = list[i];
                final c = _color(item.severity);
                return Card(
                  color: const Color(0xFF151F32),
                  margin: const EdgeInsets.only(bottom: 10),
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(12),
                    side: BorderSide(color: c.withOpacity(0.45)),
                  ),
                  child: Padding(
                    padding: const EdgeInsets.all(12),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          mainAxisAlignment: MainAxisAlignment.spaceBetween,
                          children: [
                            Text(
                              _label(item.severity),
                              style: TextStyle(
                                color: c,
                                fontWeight: FontWeight.bold,
                                fontSize: 12,
                              ),
                            ),
                            Text(
                              item.toolName,
                              style: const TextStyle(color: Colors.white54, fontSize: 12),
                            ),
                          ],
                        ),
                        const SizedBox(height: 6),
                        Text(
                          item.title,
                          style: const TextStyle(
                            color: Colors.white,
                            fontWeight: FontWeight.bold,
                            fontSize: 15,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          item.summary,
                          style: const TextStyle(color: Colors.white70, fontSize: 12.5),
                        ),
                        const SizedBox(height: 10),
                        SizedBox(
                          width: double.infinity,
                          child: ElevatedButton.icon(
                            style: ElevatedButton.styleFrom(
                              backgroundColor: Colors.cyanAccent,
                              foregroundColor: Colors.black,
                            ),
                            onPressed: () => _showSheet(item),
                            icon: const Icon(Icons.auto_awesome, size: 16),
                            label: const Text('تحليل تلقائي عبر Gemini'),
                          ),
                        ),
                      ],
                    ),
                  ),
                );
              },
            ),
          ),
        ],
      ),
    );
  }
}

class GeminiKeysTab extends StatefulWidget {
  final String backendUrl;

  const GeminiKeysTab({super.key, required this.backendUrl});

  @override
  State<GeminiKeysTab> createState() => _GeminiKeysTabState();
}

class _GeminiKeysTabState extends State<GeminiKeysTab> {
  final _storage = const FlutterSecureStorage();
  final List<TextEditingController> _ctrls = [];
  final List<bool> _obscure = [];
  final List<KeyState> _states = [];
  final List<DateTime?> _blockedUntil = [];
  bool _failover = true;
  String _log = 'يبدأ دائماً من المفتاح #1 وينتقل للتالي عند نفاد الرصيد.';
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    _load();
    _timer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (mounted) _refresh();
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    for (final c in _ctrls) {
      c.dispose();
    }
    super.dispose();
  }

  Future<void> _load() async {
    final raw = await _storage.read(key: 'gemini_api_keys');
    if (raw != null) {
      for (final item in (jsonDecode(raw) as List<dynamic>)) {
        _addField(initial: item.toString(), refreshNow: false);
      }
    }
    while (_ctrls.length < 3) {
      _addField(refreshNow: false);
    }
    _refresh();
  }

  void _addField({String initial = '', bool refreshNow = true}) {
    _ctrls.add(TextEditingController(text: initial));
    _obscure.add(true);
    _states.add(KeyState.standby);
    _blockedUntil.add(null);
    if (refreshNow) _refresh();
  }

  void _removeField(int i) {
    if (_ctrls.length <= 1) return;
    _ctrls[i].dispose();
    _ctrls.removeAt(i);
    _obscure.removeAt(i);
    _states.removeAt(i);
    _blockedUntil.removeAt(i);
    _refresh();
  }

  void _refresh() {
    final now = DateTime.now();
    int? activeIdx;
    for (int i = 0; i < _ctrls.length; i++) {
      final until = _blockedUntil[i];
      if (until != null && now.isAfter(until)) {
        _blockedUntil[i] = null;
        if (_states[i] == KeyState.exhausted) _states[i] = KeyState.standby;
      }
      if (_ctrls[i].text.trim().isEmpty) {
        _states[i] = KeyState.standby;
        continue;
      }
      if (_states[i] == KeyState.invalid) continue;
      if (_blockedUntil[i] != null && now.isBefore(_blockedUntil[i]!)) {
        _states[i] = KeyState.exhausted;
        continue;
      }
      if (activeIdx == null) {
        activeIdx = i;
        _states[i] = KeyState.active;
      } else {
        _states[i] = KeyState.standby;
      }
    }
    if (mounted) setState(() {});
  }

  void _markExhausted(int idx) {
    final prev = _states.indexOf(KeyState.active);
    setState(() {
      _states[idx] = KeyState.exhausted;
      _blockedUntil[idx] = DateTime.now().add(const Duration(minutes: 5));
    });
    _refresh();
    final next = _states.indexOf(KeyState.active);
    setState(() {
      _log = next != -1
          ? 'نفد رصيد المفتاح #${(prev == -1 ? idx : prev) + 1} ← تم الانتقال إلى المفتاح #${next + 1}'
          : 'نفد رصيد جميع المفاتيح المضافة!';
    });
  }

  Future<void> _saveAndSync() async {
    final keys =
        _ctrls.map((c) => c.text.trim()).where((k) => k.isNotEmpty).toList();
    await _storage.write(key: 'gemini_api_keys', value: jsonEncode(keys));
    _refresh();
    try {
      await http.post(
        Uri.parse('${widget.backendUrl}/api/keys/sync'),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({
          'keys': keys,
          'failover_enabled': _failover,
          'cooldown_seconds': 300,
        }),
      );
    } catch (_) {}
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('تم حفظ ${keys.length} مفاتيح بنجاح')),
    );
  }

  String _badgeText(int i) {
    switch (_states[i]) {
      case KeyState.active:
        return 'نشط الآن';
      case KeyState.exhausted:
        final rem = _blockedUntil[i]?.difference(DateTime.now());
        if (rem != null && !rem.isNegative) {
          final m = rem.inMinutes.toString().padLeft(2, '0');
          final s = (rem.inSeconds % 60).toString().padLeft(2, '0');
          return 'نفد الرصيد ($m:$s)';
        }
        return 'نفد الرصيد';
      case KeyState.invalid:
        return 'غير صالح';
      case KeyState.standby:
        return 'احتياطي';
    }
  }

  Color _badgeColor(int i) {
    switch (_states[i]) {
      case KeyState.active:
        return Colors.greenAccent;
      case KeyState.exhausted:
        return Colors.orangeAccent;
      case KeyState.invalid:
        return Colors.redAccent;
      case KeyState.standby:
        return Colors.white60;
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: const Color(0xFF0B111E),
      appBar: AppBar(
        title: const Text('مفاتيح Gemini API'),
        backgroundColor: const Color(0xFF111927),
      ),
      body: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          children: [
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: const Color(0xFF132033),
                borderRadius: BorderRadius.circular(10),
              ),
              child: Text(
                _log,
                style: const TextStyle(color: Colors.cyanAccent, fontSize: 12),
              ),
            ),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text(
                'الانتقال التلقائي عند نفاد الرصيد/الحصة',
                style: TextStyle(color: Colors.white, fontSize: 13.5),
              ),
              value: _failover,
              activeColor: Colors.cyanAccent,
              onChanged: (v) => setState(() => _failover = v),
            ),
            Expanded(
              child: ListView.builder(
                itemCount: _ctrls.length,
                itemBuilder: (_, i) {
                  final active = _states[i] == KeyState.active;
                  return Card(
                    color: const Color(0xFF151F32),
                    margin: const EdgeInsets.only(bottom: 10),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(12),
                      side: BorderSide(
                        color: active ? Colors.greenAccent : Colors.white10,
                      ),
                    ),
                    child: Padding(
                      padding: const EdgeInsets.all(12),
                      child: Column(
                        children: [
                          Row(
                            mainAxisAlignment: MainAxisAlignment.spaceBetween,
                            children: [
                              Text(
                                'مفتاح Gemini #${i + 1}',
                                style: const TextStyle(
                                  color: Colors.white,
                                  fontWeight: FontWeight.bold,
                                ),
                              ),
                              Row(
                                children: [
                                  Text(
                                    _badgeText(i),
                                    style: TextStyle(
                                      color: _badgeColor(i),
                                      fontSize: 12,
                                      fontWeight: FontWeight.bold,
                                    ),
                                  ),
                                  if (_ctrls.length > 1)
                                    IconButton(
                                      icon: const Icon(
                                        Icons.delete_outline,
                                        color: Colors.redAccent,
                                        size: 20,
                                      ),
                                      onPressed: () => _removeField(i),
                                    ),
                                ],
                              ),
                            ],
                          ),
                          const SizedBox(height: 6),
                          TextField(
                            controller: _ctrls[i],
                            obscureText: _obscure[i],
                            onChanged: (_) => _refresh(),
                            style: const TextStyle(color: Colors.white),
                            decoration: InputDecoration(
                              hintText: 'AIzaSy...',
                              hintStyle: const TextStyle(color: Colors.white30),
                              filled: true,
                              fillColor: const Color(0xFF0B111E),
                              border: OutlineInputBorder(
                                borderRadius: BorderRadius.circular(8),
                              ),
                              suffixIcon: IconButton(
                                icon: Icon(
                                  _obscure[i]
                                      ? Icons.visibility
                                      : Icons.visibility_off,
                                  color: Colors.grey,
                                ),
                                onPressed: () => setState(() {
                                  _obscure[i] = !_obscure[i];
                                }),
                              ),
                            ),
                          ),
                          Align(
                            alignment: AlignmentDirectional.centerEnd,
                            child: TextButton(
                              onPressed: () => _markExhausted(i),
                              child: const Text(
                                'محاكاة نفاد الرصيد والانتقال للتالي',
                                style: TextStyle(
                                  color: Colors.orangeAccent,
                                  fontSize: 11.5,
                                ),
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  );
                },
              ),
            ),
            Row(
              children: [
                Expanded(
                  child: OutlinedButton.icon(
                    onPressed: () => _addField(),
                    icon: const Icon(Icons.add, color: Colors.cyanAccent),
                    label: const Text(
                      'إضافة خانة',
                      style: TextStyle(color: Colors.cyanAccent),
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: ElevatedButton.icon(
                    style: ElevatedButton.styleFrom(
                      backgroundColor: Colors.cyanAccent,
                      foregroundColor: Colors.black,
                    ),
                    onPressed: _saveAndSync,
                    icon: const Icon(Icons.save),
                    label: const Text('حفظ ومزامنة'),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
