"""HashKiller UI fragment — lazy-loaded HTML injected by Shell on first activation."""

_HK_FRAGMENT = r"""
<div style="display:flex;flex-direction:column;width:100%;height:100%;overflow:hidden">

  <!-- Header: title + stats -->
  <div class="toolbar" style="flex-shrink:0;gap:10px;flex-wrap:wrap">
    <span style="color:var(--a1);font-weight:700;font-size:13px;letter-spacing:2px">&#9760; HASHKILLER</span>
    <div class="stat-chips">
      <span class="stat-chip s-total">pairs: <b id="statTotal">&#8212;</b></span>
      <span class="stat-chip s-smart">smart: <b id="statSmart">&#8212;</b></span>
      <span class="stat-chip s-warn">&#9888; warning: <b id="statWarn">&#8212;</b></span>
    </div>
  </div>

  <!-- Scrollable body -->
  <div class="hk-content">

    <!-- ═══ BLOCK 1: IMPORT ═══════════════════════════════════════════════ -->
    <div class="card">
      <div class="hk-block-hdr hdr-green">&#9654; IMPORT &mdash; paste or upload hash:plain pairs</div>
      <textarea class="import-area" id="importText" placeholder="Supported formats:
HASH:PLAIN                     8846f7eaee8fb117ad06bdd830b7586c:Password1
LM:NT:PLAIN                    aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:Password1
$NT$HASH:PLAIN                 $NT$8846f7eaee8fb117ad06bdd830b7586c:Password1
Empty password hash            31d6cfe0d16ae931b73c59d7e0c089c0:&lt;empty_password&gt;

Unknown hash types are skipped. Multiple lines accepted. Paste .potfile contents directly."></textarea>
      <div class="import-row">
        <label class="file-label" title="Upload .potfile or .txt">
          &#128196; Upload .potfile / .txt
          <input type="file" id="importFile" accept=".potfile,.pot,.txt,text/*"
                 hidden onchange="HKModule.onFileSelected(this,'fileName')">
        </label>
        <span id="fileName" class="file-name"></span>
        <button class="btn action-btn" id="importBtn" onclick="HKModule.doImport()">&#9654; IMPORT</button>
        <div class="spacer"></div>
        <button class="btn action-btn" onclick="HKModule.importServerFile()"
                title="Import a large .potfile placed on the server at hk_inbox/large.potfile">
          &#128193; SERVER FILE</button>
        <button class="btn action-btn" onclick="HKModule.importServerFile(true)"
                title="Same as SERVER FILE but uses most of the free RAM for max speed (safe — leaves headroom)">
          &#128165; RAM-KILLER</button>
      </div>
      <div class="hk-hint">
        Upload .potfile / .txt &mdash; loads hash:plain pairs from a hashcat potfile or a plain text list
        into the current database. Same formats as the paste area above; duplicates are skipped.
      </div>
      <div id="importResult" class="result-msg"></div>

      <!-- Inner block: add by password (hashed locally to NT, then usable by KILL THEM ALL) -->
      <div class="import-sub">
        <div class="card-title" style="margin-bottom:6px">
          &#43; ADD BY PASSWORD &mdash; one password per line (hashed to NT locally)
        </div>
        <textarea class="import-area" id="pwText" placeholder="One password per line. Each is converted to its NT hash and added to the DB, so KILL THEM ALL can apply it.
Password1
Summer2024!
Company@123

Blank lines and # comments are skipped."></textarea>
        <div class="import-row">
          <label class="file-label" title="Upload a password list (.txt)">
            &#128196; Upload .txt
            <input type="file" id="pwFile" accept=".txt,.lst,.dic,text/*"
                   hidden onchange="HKModule.onFileSelected(this,'pwFileName')">
          </label>
          <span id="pwFileName" class="file-name"></span>
          <button class="btn action-btn" id="pwImportBtn" onclick="HKModule.doImportPasswords()">&#9654; ADD PASSWORDS</button>
        </div>
        <div class="hk-hint">
          Upload .txt &mdash; loads a plaintext password list (one per line) and hashes each locally to NT,
          adding them as pairs so KILL THEM ALL can apply them.
        </div>
        <div id="pwResult" class="result-msg"></div>
      </div>
    </div>

    <!-- ═══ BLOCK 2: ACTIONS ══════════════════════════════════════════════ -->
    <div class="card">
      <div class="hk-block-hdr hdr-purple">&#9889; ACTIONS</div>

      <!-- Primary actions -->
      <div class="actions-row">
        <button class="btn enrich-btn" id="enrichBtn" onclick="HKModule.doSmartEnrich()" disabled
                title="Infer hash&#8594;plain pairs from this workspace&#39;s auth data">
          &#9889; SMART ENRICH</button>
        <button class="btn kill-btn" id="killBtn" onclick="HKModule.doKill()" disabled
                title="Look up all uncracked hashes in HK DB and fill Brutforced column">
          &#128477; KILL THEM ALL</button>
        <button class="btn export-btn" id="exportBtn" onclick="HKModule.exportHashes()" disabled
                title="Download all uncracked NT hashes for hashcat -m 1000">
          &#8595; HASHES.TXT</button>
        <button class="btn sync-bf-btn" id="syncBfBtn" onclick="HKModule.syncBrutforced()" disabled
                title="Clear Brutforced entries whose source pair was deleted from HK DB">
          &#8635;</button>
      </div>

      <!-- Progress area (hidden when idle) -->
      <div id="taskProgress" class="task-progress" hidden>
        <div class="progress-bar-wrap"><div class="progress-bar" id="progressBar"></div></div>
        <div class="progress-info">
          <span id="progressText" class="progress-text">Processing&#8230;</span>
          <button class="btn cancel-btn" id="cancelBtn" onclick="HKModule.cancelTask()">&#10005; Cancel</button>
        </div>
      </div>
      <div id="killResult" class="result-msg"></div>

      <!-- Dangerous zone: ALL WORKSPACES -->
      <div class="danger-zone">
        <button class="btn killall-btn" id="killAllBtn" onclick="HKModule.doKillAll()"
                title="Run Kill Them All for EVERY workspace including archived">
          &#9762; ALL WORKSPACES</button>
        <span class="danger-hint">applies to all projects incl. archived</span>
      </div>

      <!-- How to use — ACTIONS (collapsible, ENG/RUS) -->
      <div class="how-to-section">
        <div class="how-to-toggle" onclick="HKModule.toggleHowTo('howActionsBody','actionsHowArrow')">
          <span class="how-to-arrow" id="actionsHowArrow">&#9654;</span> HOW TO USE
        </div>
        <div id="howActionsBody" class="how-to-body" hidden>
          <div class="how-lang">
            <button type="button" class="how-lang-btn active" data-lang="en" onclick="HKModule.setHowLang('howActionsBody','en')">ENG</button>
            <button type="button" class="how-lang-btn" data-lang="ru" onclick="HKModule.setHowLang('howActionsBody','ru')">RUS</button>
          </div>
          <pre class="how-pre-en">
WHAT EACH BUTTON DOES
  SMART ENRICH — hash every genuine plaintext password in this project
    (credentials, custom imports, DPAPI secrets) to NT and store the pair.
    Correct by construction, no guessing. Run it first.
  KILL THEM ALL — for this project, look up every uncracked hash in the HK DB
    and fill the Brutforced column. Run after SMART ENRICH and after every import.
  HASHES.TXT — download all uncracked NT hashes for a hashcat run:
    hashcat -m 1000 hashes.txt wordlist.txt -O
    Crack them, then import the .potfile back in Block 1.
  sync (the small circular button) — drop Brutforced entries whose source pair
    was deleted from the DB. Run it if a hash still shows a password that is gone.

ALL WORKSPACES (red) — KILL THEM ALL across every project, archived included.
  Use sparingly; it touches all data.

ORDER OF USE
  1. SMART ENRICH — free pairs from data you already have.
  2. HASHES.TXT — crack with hashcat — upload .potfile in IMPORT.
  3. KILL THEM ALL — the Brutforced column fills.
  4. Turn on the HK toggle in the NXC view to see cracked passwords.
          </pre>
          <pre class="how-pre-ru" hidden>
ЧТО ДЕЛАЕТ КАЖДАЯ КНОПКА
  SMART ENRICH — хэширует каждый настоящий пароль проекта (учётки, кастомные
    импорты, DPAPI) в NT и сохраняет пару. Ошибок нет по построению — это первый шаг.
  KILL THEM ALL — по текущему проекту сверяет все невзломанные хэши с базой HK
    и заполняет колонку Brutforced. Запускать после SMART ENRICH и после каждого импорта.
  HASHES.TXT — скачивает все невзломанные NT-хэши для прогона в hashcat:
    hashcat -m 1000 hashes.txt wordlist.txt -O
    Взломали — импортируйте .potfile обратно в блоке 1.
  sync (мелкая кнопка со стрелкой) — чистит записи Brutforced, чья исходная пара
    удалена из базы. Жмите, если хэш всё ещё показывает пароль, которого уже нет.

ALL WORKSPACES (красная) — KILL THEM ALL по всем проектам, включая архивные.
  Не частите: затрагивает все данные.

ПОРЯДОК
  1. SMART ENRICH — бесплатные пары из того, что уже есть.
  2. HASHES.TXT — взлом в hashcat — загрузка .potfile в IMPORT.
  3. KILL THEM ALL — колонка Brutforced заполняется.
  4. Включите тумблер HK в NXC-виде, чтобы видеть взломанные пароли.
          </pre>
        </div>
      </div>
    </div>

    <!-- ═══ BLOCK 3: DB WORK ══════════════════════════════════════════════ -->
    <div class="card">
      <div class="hk-block-hdr hdr-orange">&#128190; DB WORK</div>

      <!-- Row 1: download / upload -->
      <div class="actions-row" style="margin-bottom:10px">
        <button class="btn dump-btn" onclick="HKModule.dumpDb()"
                title="Download full hashkiller.db file">
          &#8659; DOWNLOAD DB</button>

        <label class="file-label upload-label" title="Upload another hashkiller.db to merge (non-destructive)">
          &#8657; UPLOAD DB
          <input type="file" id="uploadDbFile" accept=".db,application/octet-stream"
                 hidden onchange="HKModule.onFileSelected(this,'uploadFileName');HKModule.doUploadDb()">
        </label>
        <span id="uploadFileName" class="file-name"></span>
      </div>
      <div id="uploadResult" class="result-msg" style="margin-bottom:10px"></div>

      <!-- Row 2: exports -->
      <div class="actions-row" style="margin-bottom:10px">
        <button class="btn smart-export-btn" onclick="HKModule.exportSmart()"
                title="Export all SMART-inferred pairs as hash:plain text">
          &#8659; EXPORT SMART</button>
        <button class="btn warn-export-btn" onclick="HKModule.exportWarning()"
                title="Export all conflicting pairs (warning=true) for review">
          &#9888;&#8659; EXPORT WARNING</button>
      </div>

      <!-- Row 3: delete pair (separated from exports on purpose) -->
      <div class="delete-sep"></div>
      <div class="card-title" style="margin-top:4px;margin-bottom:6px">
        DELETE PAIR — by hash or plaintext
      </div>
      <div class="hk-hint" style="margin-bottom:8px">
        Enter a hash (32-hex), a plaintext, or a hash:plain pair. Matches are shown for review first &mdash;
        nothing is deleted until you confirm. DELETE FROM FILE removes every match from an uploaded list in one go.
      </div>
      <div class="delete-wrap">
        <input type="text" id="deleteInput"
               placeholder="hash (32-hex), plaintext, or hash:plain — confirmed before delete">
        <div class="delete-btn-row">
          <button class="btn delete-btn" onclick="HKModule.deleteByValue()">&#10005; DELETE</button>
          <div class="spacer"></div>
          <span id="deleteFileName" class="file-name"></span>
          <label class="file-label" title="Bulk delete: upload a txt of hash:plain or hash lines (e.g. the EXPORT WARNING file) — deletes all matches, no per-pair confirm">
            &#128196; DELETE FROM FILE
            <input type="file" accept=".txt,.potfile,.pot,text/*" hidden
                   onchange="HKModule.onFileSelected(this,'deleteFileName');HKModule.deleteFromFile(this)">
          </label>
        </div>
      </div>
      <div id="deleteResult" class="result-msg"></div>
      <!-- Confirmation area (hidden until matches found) -->
      <div id="deleteConfirm" class="delete-confirm" hidden>
        <div class="delete-confirm-list" id="deleteConfirmList"></div>
        <div class="delete-confirm-btns">
          <button class="btn delete-btn"   onclick="HKModule.confirmDelete()">&#10005; Confirm Delete</button>
          <button class="btn"            onclick="HKModule.cancelDelete()">Cancel</button>
        </div>
      </div>
    </div>

    <!-- ═══ BLOCK 4: HOW TO USE ═══════════════════════════════════════════ -->
    <div class="card how-to">
      <div class="hk-block-hdr hdr-dim how-to-toggle" onclick="HKModule.toggleHowTo()">
        <span class="how-to-arrow" id="howArrow">&#9654;</span> HOW TO USE &mdash; HASHKILLER
      </div>
      <div id="howToBody" class="how-to-body" hidden>
        <div class="how-lang">
          <button type="button" class="how-lang-btn active" data-lang="en" onclick="HKModule.setHowLang('howToBody','en')">ENG</button>
          <button type="button" class="how-lang-btn" data-lang="ru" onclick="HKModule.setHowLang('howToBody','ru')">RUS</button>
        </div>
        <pre class="how-pre-en">
IMPORT (Block 1)
  Paste hash:plain pairs or upload a .potfile directly from hashcat.
  Supported formats:
    HASH:PLAIN          — 8846f7eaee8fb117ad06bdd830b7586c:Password1
    LM:NT:PLAIN         — aad3b435...:8846f7...:Password1
    $NT$HASH:PLAIN      — $NT$8846f7...:Password1
  Unknown hash types are silently skipped.
  The empty NT hash (31d6...) is always stored as &lt;empty_password&gt;.

  ADD BY PASSWORD — paste (or upload) a plaintext password list, one per line.
    Each password is hashed locally to its NT hash and stored as a pair, so
    KILL THEM ALL applies it just like an imported hash:plain pair. Use it to
    push a wordlist / known passwords straight into the DB without hashcat.
    Blank lines and # comments are skipped; passwords are stored verbatim.

  SERVER FILE — for very large potfiles (multi-GB) that are impractical to
    upload through the browser. Place the file on the server at
    hk_inbox/large.potfile (via scp / rsync / direct disk), then click
    SERVER FILE: it confirms the file size, then streams it into the DB in
    the background (progress shown in ACTIONS). Same formats and rules as
    above. The file is never auto-deleted — remove it manually when done.
    If the import is cancelled or the server restarts mid-run, it is safe to
    re-import the same file: duplicate pairs are skipped automatically.

  RAM-KILLER — same as SERVER FILE but devotes most of the free RAM to the
    DB cache for maximum speed on a large disk-bound database. Safe: it always
    leaves headroom so the host stays alive. Use it for the heaviest imports.

ACTIONS (Block 2)
  ① SMART ENRICH — hashes every genuine plaintext password in the selected
      workspace (credentials + custom imports + DPAPI secrets, credtype=plaintext;
      empty/sentinel values skipped) to its NT hash locally and stores the
      hash:plaintext pair with smart=true. No host/login heuristics: every pair is
      correct by construction. Already-cracked (brutforced) values are not a source.

  ② KILL THEM ALL — for the selected workspace: looks up every uncracked hash in
      HK DB and writes the cracked password into the Brutforced column.
      Run after SMART ENRICH and/or after importing a .potfile.

  ③ HASHES.TXT — downloads all uncracked NT hashes from the workspace in plain
      text, ready for hashcat:  hashcat -m 1000 hashes.txt wordlist.txt -O

  ALL WORKSPACES — runs Kill Them All across ALL projects (including archived).

DB WORK (Block 3)
  DOWNLOAD DB     — export the full hashkiller.db file (backup / share).
  UPLOAD DB       — merge another operator's hashkiller.db (non-destructive).
                    Conflicting pairs (same hash, different plaintext) get
                    warning=true — both values are kept for review.
  EXPORT SMART    — download all smart=true pairs (hash:plain, one per line).
  EXPORT WARNING  — download all warning=true pairs for manual review.
  DELETE PAIR     — remove a wrong / false-positive pair.
                    Enter a hash, plaintext, or hash:plain pair.
                    A preview is shown before deletion — confirm to proceed.
                    If the value matches entries in both the hash and plaintext
                    columns of different records, a list is shown for review.
  DELETE FROM FILE — bulk delete. Upload a txt with one hash:plain or hash per
                    line (e.g. the EXPORT WARNING file): every match is removed
                    at once, with a single confirm instead of one per pair.
                    Handy to clear many conflicts in one go.

Typical workflow:
  1. Select workspace → SMART ENRICH  (free pairs from existing data)
  2. HASHES.TXT → crack with hashcat → upload .potfile via IMPORT
  3. KILL THEM ALL → hashes resolved in Brutforced column
  4. Enable &#128275; HK toggle in NXC view to show cracked passwords
        </pre>
        <pre class="how-pre-ru" hidden>
ИМПОРТ (блок 1)
  Вставьте пары hash:plain или загрузите .potfile прямо из hashcat.
  Поддерживаемые форматы:
    HASH:PLAIN          — 8846f7eaee8fb117ad06bdd830b7586c:Password1
    LM:NT:PLAIN         — aad3b435...:8846f7...:Password1
    $NT$HASH:PLAIN      — $NT$8846f7...:Password1
  Незнакомые типы хэшей молча пропускаются.
  Пустой NT-хэш (31d6...) всегда хранится как &lt;empty_password&gt;.

  ADD BY PASSWORD — вставьте (или загрузите) список паролей, по одному на строку.
    Каждый пароль хэшируется локально в NT и сохраняется как пара, так что
    KILL THEM ALL применит его так же, как импортированную пару hash:plain.
    Удобно залить словарь или известные пароли в базу без hashcat.
    Пустые строки и комментарии с # пропускаются; пароли пишутся как есть.

  SERVER FILE — для очень больших potfile (несколько ГБ), которые неудобно гонять
    через браузер. Положите файл на сервер в hk_inbox/large.potfile (scp / rsync
    или напрямую на диск) и нажмите SERVER FILE: размер подтвердится, файл
    польётся в базу в фоне (прогресс в ACTIONS). Форматы и правила те же.
    Файл сам не удаляется — уберите вручную, когда закончите.
    Если импорт прерван или сервер упал — тот же файл можно импортировать снова:
    дубликаты пар пропускаются автоматически.

  RAM-KILLER — то же, что SERVER FILE, но отдаёт большую часть свободной RAM
    под кэш базы ради максимальной скорости на большом диске. Безопасно: всегда
    оставляет запас, машина не падает. Для самых тяжёлых импортов.

ACTIONS (блок 2)
  ① SMART ENRICH — хэширует в NT каждый настоящий пароль выбранного проекта
      (учётки + кастомные импорты + DPAPI, credtype=plaintext; пустые/служебные
      значения пропускаются) и сохраняет пару с флагом smart=true. Никаких
      эвристик по хост/логину — каждая пара верна по построению. Уже взломанные
      (brutforced) значения источником не считаются.

  ② KILL THEM ALL — по выбранному проекту сверяет все невзломанные хэши с базой
      HK и пишет найденный пароль в колонку Brutforced.
      Запускайте после SMART ENRICH и/или после импорта .potfile.

  ③ HASHES.TXT — скачивает все невзломанные NT-хэши проекта текстом, готово для
      hashcat:  hashcat -m 1000 hashes.txt wordlist.txt -O

  ALL WORKSPACES — KILL THEM ALL по всем проектам (включая архивные).

DB WORK (блок 3)
  DOWNLOAD DB     — выгрузить весь файл hashkiller.db (бэкап / передача).
  UPLOAD DB       — слить чужой hashkiller.db (без потерь).
                    Конфликтующие пары (тот же хэш, другой пароль) получают
                    warning=true — оба значения сохраняются для разбора.
  EXPORT SMART    — скачать все пары smart=true (hash:plain, по строке).
  EXPORT WARNING  — скачать все пары warning=true для ручной проверки.
  DELETE PAIR     — удалить неверную / ложную пару.
                    Введите хэш, пароль или пару hash:plain.
                    Сначала показывается предпросмотр — удаление только после
                    подтверждения. Если значение совпадает и в колонке хэшей, и
                    в колонке паролей у разных записей, покажется список на разбор.
  DELETE FROM FILE — массовое удаление. Загрузите txt с hash:plain или хэшем на
                    строку (например, файл EXPORT WARNING): все совпадения
                    удаляются разом, с одним подтверждением вместо каждого по
                    отдельности. Удобно, чтобы быстро вычистить кучу конфликтов.

ТИПИЧНЫЙ ПОРЯДОК:
  1. Выбрать проект → SMART ENRICH  (бесплатные пары из имеющихся данных)
  2. HASHES.TXT → взлом в hashcat → загрузка .potfile через IMPORT
  3. KILL THEM ALL → хэши закрыты в колонке Brutforced
  4. Включить тумблер &#128275; HK в NXC-виде, чтобы видеть взломанные пароли
        </pre>
      </div>
    </div>

  </div><!-- /hk-content -->
</div>
"""


def get_ui_fragment() -> str:
    return _HK_FRAGMENT
