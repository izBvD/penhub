"""Toolbox UI fragment — lazy-loaded HTML injected by Shell on first activation."""

_TB_FRAGMENT = r"""
<div style="display:flex;flex-direction:column;width:100%;height:100%;overflow:hidden">

  <!-- Header -->
  <div class="toolbar" style="flex-shrink:0;gap:10px;flex-wrap:wrap">
    <span style="color:var(--a1);font-weight:700;font-size:13px;letter-spacing:2px">&#9881; TOOLBOX</span>
  </div>

  <!-- Scrollable body -->
  <div class="tb-content">

    <!-- ═══ BLOCK 1: CUSTOM IMPORT ══════════════════════════════════════════ -->
    <div class="card">
      <div class="tb-block-hdr hdr-green">&#8679; CUSTOM IMPORT</div>
      <div class="tb-hint" style="margin-bottom:12px">
        Download the XLSX template, fill in your credentials, then upload to a workspace.<br>
        Columns: Proto &middot; IP &middot; Port &middot; Domain &middot;
        <strong style="color:var(--fg0)">Login</strong> &middot;
        <strong style="color:var(--fg0)">Password</strong> &middot;
        Type &middot; URL &middot; Source &middot; Comment.<br>
        <span style="color:var(--a3)">&bull;</span>
        Login <em>or</em> Password required (at least one per row).
      </div>
      <div class="actions-row">
        <button class="btn tb-dl-btn" onclick="TBModule.downloadCustomImportTemplate()"
                title="Download XLSX template — fill it in, then upload">
          &#8595; DOWNLOAD TEMPLATE</button>
        <button class="btn tb-spray-btn" onclick="TBModule.importCustomFile()"
                title="Upload filled XLSX — imports into the current workspace">
          &#8679; IMPORT XLSX</button>
      </div>
      <input type="file" id="customImportFile"
             accept=".xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
             style="display:none">
      <div id="customImportResult" class="result-msg"></div>

      <!-- Domain Admin Watchlist — separated like spray section in NXCEXTRACTOR -->
      <div class="tb-spray-section">
        <div class="tb-section-label">DOMAIN ADMIN WATCHLIST</div>
        <div style="color:var(--fg1);font-size:10px;margin-bottom:8px;line-height:1.6">
          Upload a list of known domain admin usernames.
          PenHub will track them in ADM CREDS &mdash; gray until found, auto-marked when synced.
        </div>
        <div class="tb-input-row" style="margin-bottom:5px">
          <input type="text" id="dalDomain" class="tb-input tb-input-fixed"
                 autocomplete="off" spellcheck="false">
          <button class="btn tb-spray-btn" onclick="TBModule.dalUpload()"
                  title="Upload TXT file: one username per line, lines &gt; 50 chars skipped">
            &#8679; ADD USER LIST</button>
        </div>
        <div class="tb-or-sep">OR</div>
        <div class="tb-input-row" style="margin-bottom:5px">
          <input type="text" id="dalUsername" class="tb-input tb-input-fixed"
                 placeholder="administrator" autocomplete="off" spellcheck="false">
          <button class="btn tb-spray-btn" onclick="TBModule.dalAddOne()"
                  title="Add a single domain admin username">
            &#43; ADD ONE ADM USER</button>
        </div>
        <input type="file" id="dalFileInput" accept=".txt,text/plain" style="display:none">
        <div id="dalResult" class="result-msg"></div>
      </div>

      <!-- How to use (collapsible) -->
      <div class="tb-spray-section">
        <div class="tb-spray-label how-to-toggle" onclick="TBModule.toggleHowTo('1')">
          <span class="how-to-arrow" id="tbHowArrow1">&#9654;</span> HOW TO USE
        </div>
        <div id="tbHowToBody1" class="how-to-body" hidden>
          <div class="how-lang">
            <button type="button" class="how-lang-btn active" data-lang="en" onclick="TBModule.setHowLang('1','en')">ENG</button>
            <button type="button" class="how-lang-btn" data-lang="ru" onclick="TBModule.setHowLang('1','ru')">RUS</button>
          </div>
          <pre class="how-pre-en">
CUSTOM IMPORT
  Download the XLSX template, fill in credentials, then upload to the current workspace.
  Login or Password required per row — all other columns are optional.

DOMAIN ADMIN WATCHLIST
  Upload a TXT file with one domain admin username per line (lines &gt; 50 chars are skipped).
  Enter the domain exactly as shown in the Domain column of ADM CREDS.
  Uploaded usernames appear grayed out in ADM CREDS until their credentials are found via sync.
  When a matching credential is synced, it is automatically marked as an ADM CRED.
  Use CLEAR ADM GHOSTS (in manage mode) to remove unmatched entries.
          </pre>
          <pre class="how-pre-ru" hidden>
КАСТОМНЫЙ ИМПОРТ
  Скачайте шаблон XLSX, заполните учётки и загрузите файл в текущий воркспейс.
  В каждой строке нужен логин или пароль, остальные колонки можно не заполнять.

СПИСОК ДОМЕННЫХ АДМИНОВ
  Загрузите TXT, по одному имени на строку (строки длиннее 50 символов отбрасываются).
  Домен пишите ровно так, как он показан в колонке Domain в ADM CREDS.
  Свежие имена висят в ADM CREDS серыми, пока синхронизация не найдёт их учётки.
  Когда находится подходящая учётка, она автоматически помечается как ADM CRED.
  Несопоставленные имена убирает CLEAR ADM GHOSTS в manage-режиме.
          </pre>
        </div>
      </div>
    </div>

    <!-- Block 2: EXCLUSIONS -->
    <div class="card">
      <div class="tb-block-hdr hdr-purple">&#128683; EXCLUSIONS</div>
      <div class="tb-hint">One per line: IPv4, CIDR or hostname. Lines starting with # are ignored. Matched hosts are hidden across working views (the HIDDEN tabs still show them); their credentials and DPAPI are hidden only when found solely on excluded hosts. Removing an exact-IP line restores that host unless another rule still covers it. Rule-based form of the manage-mode HIDDEN HOSTS feature.</div>
      <textarea id="tbExclusionsText" class="tb-textarea" rows="8" spellcheck="false" placeholder="10.0.0.5
10.10.0.0/16
dc01.corp.local"></textarea>
      <div class="actions-row">
        <button class="btn tb-dl-btn" onclick="TBModule.checkExclusions()">CHECK</button>
        <button class="btn tb-copy-btn" onclick="TBModule.saveExclusions()">SAVE</button>
      </div>
      <div id="tbExclusionsResult" class="result-msg"></div>
    </div>

    <!-- ═══ BLOCK 3: NXCEXTRACTOR LISTS ════════════════════════════════════ -->
    <div class="card">
      <div class="tb-block-hdr hdr-cyan">&#8595; NXCEXTRACTOR LISTS</div>

      <!-- Primary export buttons -->
      <div class="actions-row" style="margin-bottom:14px">
        <button class="btn tb-dl-btn" onclick="TBModule.downloadLogins()"
                title="Unique usernames (credentials + DPAPI SMB), lowercased — GUEST excluded">
          &#8595; ALL UNIQ LOGINS</button>
        <button class="btn tb-dl-btn" onclick="TBModule.downloadPasswords()"
                title="Unique plaintext passwords (credentials + DPAPI SMB) — HK-Brute applied">
          &#8595; ALL UNIQ PASS</button>
        <button class="btn tb-dl-btn" onclick="TBModule.downloadHashes()"
                title="Unique uncracked NT hashes (Brutforced column empty)">
          &#8595; ALL UNIQ HASHES</button>
        <button class="btn tb-dl-btn" onclick="TBModule.downloadIPs()"
                title="Unique IP addresses of all discovered hosts">
          &#8595; ALL UNIQ IP</button>
      </div>

      <!-- Spray archive — separated visually -->
      <div class="tb-spray-section">
        <div class="tb-spray-label">nxc &ndash;&ndash;no-bruteforce &ndash;&ndash;continue-on-success lists</div>
        <div class="actions-row" style="margin-bottom:6px">
          <button class="btn tb-spray-btn" onclick="TBModule.downloadSprayArchive()"
                  title="ZIP: not_pwn3d_ip.txt + plaintext_logins/passes.txt + hashes_logins/passes.txt (line-paired)">
            &#8595; DOWNLOAD ARCHIVE</button>
          <button class="btn tb-spray-btn" onclick="TBModule.downloadNotPwndIps()"
                  title="Hosts with no admin access (not_pwn3d_ip.txt)">
            &#8595; NOT PWN3D IPs</button>
        </div>
        <div class="tb-hint">
          archive: not_pwn3d_ip.txt &mdash; plaintext_logins/passes.txt &mdash; hashes_logins/passes.txt
          &mdash; line-paired, ready for nxc spray
        </div>
      </div>

      <!-- How to use (collapsible) -->
      <div class="tb-spray-section">
        <div class="tb-spray-label how-to-toggle" onclick="TBModule.toggleHowTo('2')">
          <span class="how-to-arrow" id="tbHowArrow2">&#9654;</span> HOW TO USE
        </div>
        <div id="tbHowToBody2" class="how-to-body" hidden>
          <div class="how-lang">
            <button type="button" class="how-lang-btn active" data-lang="en" onclick="TBModule.setHowLang('2','en')">ENG</button>
            <button type="button" class="how-lang-btn" data-lang="ru" onclick="TBModule.setHowLang('2','ru')">RUS</button>
          </div>
          <pre class="how-pre-en">
ALL UNIQ LOGINS  — unique usernames (credentials + DPAPI SMB), lowercased, GUEST excluded.
ALL UNIQ PASS    — unique plaintext passwords (credentials + DPAPI SMB). HK-Brute applied: cracked hashes count as plaintext.
ALL UNIQ HASHES  — unique NT hashes with no cracked plaintext (Brutforced column empty).
ALL UNIQ IP      — unique IP addresses of all discovered hosts.

SPRAY ARCHIVE (--no-bruteforce)
  Downloads a ZIP with 5 files for nxc credential spray against non-owned hosts:
    not_pwn3d_ip.txt                             — target hosts with no admin access yet
    plaintext_logins.txt / plaintext_passes.txt  — login per line, matching password per line
    hashes_logins.txt    / hashes_passes.txt      — login per line, matching NT hash per line
  Line counts are guaranteed equal within each pair (one credential per line).

  Typical use:
    nxc smb not_pwn3d_ip.txt -u plaintext_logins.txt -p plaintext_passes.txt --no-bruteforce --continue-on-success
    nxc smb not_pwn3d_ip.txt -u hashes_logins.txt -H hashes_passes.txt --no-bruteforce --continue-on-success

NOT PWN3D IPs — downloads not_pwn3d_ip.txt separately (all hosts with no admin access).
          </pre>
          <pre class="how-pre-ru" hidden>
ALL UNIQ LOGINS  — уникальные логины (учётки + DPAPI SMB), в нижнем регистре, GUEST отброшен.
ALL UNIQ PASS    — уникальные пароли в открытом виде (учётки + DPAPI SMB). С учётом HK-Brute: взломанные хэши засчитываются как пароли.
ALL UNIQ HASHES  — уникальные NT-хэши, чей пароль ещё не найден (колонка Brutforced пустая).
ALL UNIQ IP      — уникальные IP всех найденных хостов.

АРХИВ ДЛЯ СПРЕЯ (--no-bruteforce)
  Отдаёт ZIP с пятью файлами для перебора учёток через nxc по хостам, где админ-доступа пока нет:
    not_pwn3d_ip.txt                             — хосты без админ-доступа
    plaintext_logins.txt / plaintext_passes.txt  — по логину на строку, напротив пароль
    hashes_logins.txt    / hashes_passes.txt     — по логину на строку, напротив NT-хэш
  Внутри каждой пары число строк одинаковое: одна учётка на строку.

  Как обычно запускают:
    nxc smb not_pwn3d_ip.txt -u plaintext_logins.txt -p plaintext_passes.txt --no-bruteforce --continue-on-success
    nxc smb not_pwn3d_ip.txt -u hashes_logins.txt -H hashes_passes.txt --no-bruteforce --continue-on-success

NOT PWN3D IPs — качает только not_pwn3d_ip.txt (все хосты без админ-доступа).
          </pre>
        </div>
      </div>
    </div>

    <!-- ═══ BLOCK 4: OPERATOR ENVIRONMENT ═══════════════════════════════════ -->
    <div class="card">
      <div class="tb-block-hdr hdr-orange">&#128295; OPERATOR ENVIRONMENT CONFIG</div>

      <!-- Group 1: Download scripts -->
      <div class="tb-env-group">
        <div class="tb-env-label" style="color:var(--fg0)">INSTALL KALI SCRIPTS:</div>
        <div class="actions-row">
          <button class="btn tb-dl-btn" onclick="TBModule.downloadScripts()"
                  title="Download nxc_collector, nxc_updater.py, nxce.py, dicgenerat.py, collector_dc.py, collector_hosts.py, collector_enum_cve.py as ZIP">
            &#8595; DOWNLOAD SCRIPTS</button>
          <span class="tb-hint" style="margin-left:4px">
            Install or Update: <code>./nxc_collector --install</code> &mdash; then reopen terminal
          </span>
        </div>
      </div>

      <!-- Group 2: Copy workspace config string -->
      <div class="tb-env-group">
        <div class="tb-env-label">COPY CONFIG STRING</div>
        <div class="tb-input-row">
          <input type="text" id="tbOperator" class="tb-input tb-input-fixed"
                 placeholder="OPERATOR (required)" autocomplete="off" spellcheck="false">
          <button class="btn tb-copy-btn" onclick="TBModule.copyConfig()"
                  title="Copy nxc_collector -ws config string to clipboard">
            &#10021; COPY CONFIG</button>
        </div>
        <div class="tb-hint" style="margin-top:6px">
          Copies a ready-to-run <code>nxc_collector</code> command that writes the client config &mdash;
          running it on your Kali box sets up this project and points the operator scripts at this server.
        </div>
        <div id="copyConfigResult" class="result-msg"></div>
      </div>

      <!-- Group 3: BloodHound config string -->
      <div class="tb-env-group">
        <div class="tb-env-label">COPY BLOODHOUND CONFIG STRING</div>
        <div class="tb-bh-grid">
          <span class="tb-field-label">--bh-ip</span>
          <input type="text" id="tbBhIp" class="tb-input" placeholder="BloodHound IP (required)"
                 autocomplete="off" spellcheck="false">
          <span class="tb-field-label">--bh-login</span>
          <input type="text" id="tbBhLogin" class="tb-input" value="neo4j"
                 autocomplete="off" spellcheck="false">
          <span class="tb-field-label">--bh-pass</span>
          <input type="text" id="tbBhPass" class="tb-input" value="bloodhoundcommunityedition"
                 autocomplete="off" spellcheck="false">
          <span class="tb-field-label">--bh-port</span>
          <input type="text" id="tbBhPort" class="tb-input tb-input-sm" value="7687"
                 autocomplete="off" spellcheck="false">
          <span class="tb-field-label">--bh-enable</span>
          <select id="tbBhEnable" class="tb-select">
            <option value="true" selected>true</option>
            <option value="false">false</option>
          </select>
        </div>
        <div class="actions-row" style="margin-top:8px">
          <button class="btn tb-copy-btn" onclick="TBModule.copyBhConfig()"
                  title="Copy nxc_collector --bh-setup config string to clipboard">
            &#10021; COPY BH CONFIG</button>
        </div>
        <div class="tb-hint" style="margin-top:6px">
          Copies the <code>--bh-setup</code> string for configuring BloodHound (neo4j) in nxc on your Kali box.
        </div>
        <div id="copyBhConfigResult" class="result-msg"></div>
      </div>

      <!-- How to use dicgenerat (collapsible) -->
      <div class="tb-spray-section">
        <div class="tb-spray-label how-to-toggle" onclick="TBModule.toggleHowTo('3')">
          <span class="how-to-arrow" id="tbHowArrow3">&#9654;</span> HOW TO USE &mdash; dicgenerat
        </div>
        <div id="tbHowToBody3" class="how-to-body" hidden>
          <div class="how-lang">
            <button type="button" class="how-lang-btn active" data-lang="en" onclick="TBModule.setHowLang('3','en')">ENG</button>
            <button type="button" class="how-lang-btn" data-lang="ru" onclick="TBModule.setHowLang('3','ru')">RUS</button>
          </div>
          <pre class="how-pre-en">
dicgenerat — spray dictionary generator. Installed with the operator scripts
(nxc_collector --install), run manually — it is NOT scheduled. Pulls the
workspace creds from the server and builds two wordlists.

USAGE:
    dicgenerat                 # current workspace from ~/.nxc-collector.conf
    dicgenerat -ws myproj      # override workspace
    dicgenerat -o /tmp/dict    # output directory (default: current)

OUTPUT (named after the workspace):
    &lt;ws&gt;_base.txt     — unique plaintext passwords (incl. bruteforced) + logins
                       + domains (lower) + DPAPI logins/passwords.
    &lt;ws&gt;_mutated.txt  — login mutations: strip → EN→RU translit typed on the EN
                       keyboard layout → case variants → digit/symbol + year tails.

STRIP FLAGS — build the stem before mutating (handy for initials like AVivanov):
    -sb SEP   cut the first SEP from the left and everything before it   (AV_ivanov → ivanov)
    -sa SEP   cut the last SEP and everything after it                   (ivanov_av → ivanov)
    -b N      cut exactly N chars from the front                         (AVivanov -b 2 → ivanov)
    -a N      cut exactly N chars from the back
  Order inside one rule: sb → sa → b → a. Several rules are merged:
    --add-original            also run logins WITHOUT any strip and merge the result
    --additional-rule "RULE"  extra strip rule set, e.g. --additional-rule "-b 2 -a 1"
                              (repeatable)

OFFLINE / QUIET:
    --offline-file PATH   take logins from a local file (one per line), no API call,
                          no config/server needed — mutations are the same
    --no-progress         disable the generation progress bar

CRACK THE UN-BRUTEFORCED HASHES
  In HashKiller, ③ HASHES.TXT downloads every uncracked NT hash as &lt;ws&gt;_hashes.txt.
  Run a straight dictionary attack (-m 1000 = NTLM) with the generated wordlist:

    hashcat -a 0 -m 1000 &lt;ws&gt;_hashes.txt &lt;ws&gt;_mutated.txt

  (also worth a pass against &lt;ws&gt;_base.txt). Feed cracked plaintexts back via
  HashKiller import, then KILL THEM ALL to fill the Brutforced column.
          </pre>
          <pre class="how-pre-ru" hidden>
dicgenerat — генератор словарей для спрея. Ставится вместе с операторскими
скриптами (nxc_collector --install), запускается вручную — по расписанию не ходит.
Тянет учётки воркспейса с сервера и собирает два словаря.

ЗАПУСК:
    dicgenerat                 # текущий воркспейс из ~/.nxc-collector.conf
    dicgenerat -ws myproj      # взять другой воркспейс
    dicgenerat -o /tmp/dict    # куда писать (по умолчанию — текущий каталог)

ЧТО НА ВЫХОДЕ (имена по воркспейсу):
    &lt;ws&gt;_base.txt     — уникальные пароли в открытом виде (включая взломанные), логины,
                       домены (в нижнем регистре), логины/пароли из DPAPI.
    &lt;ws&gt;_mutated.txt  — производные от логинов: срез → транслит EN→RU (будто набрано
                       на EN-раскладке) → варианты регистра → хвосты из цифр/символов и годов.

СРЕЗ ЛОГИНА — готовим основу перед мутацией (удобно для инициалов вроде AVivanov):
    -sb SEP   срезать первый SEP слева и всё, что до него      (AV_ivanov → ivanov)
    -sa SEP   срезать последний SEP и всё, что после него      (ivanov_av → ivanov)
    -b N      срезать ровно N символов спереди                 (AVivanov -b 2 → ivanov)
    -a N      срезать ровно N символов сзади
  Порядок внутри одного правила: sb → sa → b → a. Правила можно совмещать:
    --add-original            ещё прогнать логины совсем без среза и склеить результат
    --additional-rule "RULE"  дополнительный набор флагов среза, например --additional-rule "-b 2 -a 1"
                              (можно повторять)

БЕЗ СЕРВЕРА / БЕЗ ПРОГРЕССА:
    --offline-file PATH   взять логины из локального файла (по одному на строку), к API
                          не обращаться, конфиг и сервер не нужны — мутации те же
    --no-progress         не показывать полосу прогресса

КАК ДОБИТЬ ОСТАВШИЕСЯ ХЭШИ
  В HashKiller кнопка ③ HASHES.TXT скачивает все непробрученные NT-хэши в &lt;ws&gt;_hashes.txt.
  Дальше обычная атака по словарю (-m 1000 = NTLM) со сгенерированным списком:

    hashcat -a 0 -m 1000 &lt;ws&gt;_hashes.txt &lt;ws&gt;_mutated.txt

  (стоит попробовать и &lt;ws&gt;_base.txt). Найденные пароли верните через импорт в
  HashKiller и нажмите KILL THEM ALL — колонка Brutforced заполнится.
          </pre>
        </div>
      </div>

    </div><!-- /card operator env -->

  </div><!-- /tb-content -->
</div>
"""


def get_ui_fragment() -> str:
    return _TB_FRAGMENT
