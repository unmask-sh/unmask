(async function(){
  // The first statement, before anything that could throw: the inline
  // bootstrap in challenge.html waits a few seconds for this mark and, not
  // seeing it, tells the visitor the browser cannot run this page.  A
  // browser too old to parse this file (async functions) never gets here.
  // Where this script is a file the page names and the file did not arrive,
  // the same bootstrap asks for the page with the script inside it.
  window.__unmaskStarted = true;
  // _preview=1 mode: see the early-return below `document.getElementById('msg').textContent=t.verify`.
  // We let setup run far enough to apply the brand / preset / site-name overlay
  // and paint the spinner text, then bail before any PoW or beacon work runs.

  // ============================================================
  // multi-site support: extract site ID from our own URL pathname.
  //   /unmask/challenge/              → site = "default" (production serve)
  //   /unmask/test/site/test-1/      → site = "test-1"
  //   /unmask/test/site/shop.ex.jp/  → site = "shop.ex.jp" (host-derived id,
  //                                     used by the test-page site picker)
  //   /unmask/challenge.html          → site = "default" (legacy)
  // The site-scoped preview lives under /test/ so the production
  // /unmask/challenge/ path has exactly one shape -- site ids (which contain
  // dots) never appear under it, which is what made the own-page detection
  // below drift from this parser once.
  // All fetch URLs are built as API_BASE + "/" + relative path.
  // ============================================================
  var SITE = 'default';
  var m = location.pathname.match(/^\/unmask\/test\/site\/([a-z0-9][a-z0-9.-]*)\/?$/);
  if (m) SITE = m[1];
  var API_BASE = '/unmask/api' + (SITE === 'default' ? '' : '/' + SITE);
  // ask: fetch, with this site's cookies on the request and the answer's kept.
  // That is fetch's default now.  In Safari before 12, Chrome before 72 and
  // Firefox before 61 the default was neither: the daemon saw no pass in the
  // call for the roaming credential, and the pass a solved CAPTCHA is answered
  // with was thrown away.
  function ask(url, init){
    init = init || {};
    init.credentials = 'same-origin';
    return fetch(url, init);
  }

  // ============================================================
  // Invisible display style: the <head> inline script stamped
  // data-unmask-style before first paint, and the CSS is holding the card at
  // opacity 0.  Reveal when the operator's blank window elapses -- or the
  // moment any screen needs the visitor (CAPTCHA, error), whichever is first.
  // A solve that beats the timer redirects with nothing ever shown, so the
  // visit reads as a plain navigation.  revealNow is idempotent; the fade
  // duration comes from reveal_fade_ms (0 = pop in with no fade).
  // ============================================================
  var _de = document.documentElement;
  var _invisible = _de.getAttribute('data-unmask-style') === 'invisible';
  function revealNow(){
    if (!_invisible || _de.hasAttribute('data-unmask-reveal')) return;
    var fade = (window.UNMASK && window.UNMASK.reveal_fade_ms) | 0;
    if (fade < 0) fade = 0;
    try { _de.style.setProperty('--unmask-fade', fade + 'ms'); } catch (_) {}
    _de.setAttribute('data-unmask-reveal', '1');
  }
  if (_invisible) {
    var _rev = (window.UNMASK && window.UNMASK.invisible_reveal_ms) | 0;
    if (_rev <= 0) _rev = 1200;
    // A backgrounded tab may clamp this timer; that only delays a reveal
    // nobody is looking at.
    setTimeout(revealNow, _rev);
  }

  // ============================================================
  // debug log send (for investigating challenge loop stalls)
  //   beacons each phase's state to API_BASE + '/debug'
  //   - rate limit is implemented server-side (same IP, 20 per 5 min)
  //   - browsers without sendBeacon fall back to fetch keepalive
  //   - errors stay silent (don't disturb the normal challenge flow)
  // ============================================================
  var _bcSeq = 0;
  // _bcClip: a string for a beacon, cut to n characters (a browser's error
  // message or a path can run to kilobytes; the record cannot).
  function _bcClip(v, n){
    try { v = String(v == null ? '' : v); } catch (_) { return ''; }
    return v.length > n ? v.slice(0, n) : v;
  }
  function _bcDebug(phase, extra){
    // Remember the last phase reached so an abandonment beacon can say WHERE
    // the visitor gave up.  Recording it here rather than at each call site
    // means a phase added later is covered without anyone remembering to.
    // 'abandon' itself is excluded so it cannot overwrite the phase it is
    // reporting about.
    if (phase !== 'abandon') { try { window.__unmaskPhase = phase; } catch (_) {} }
    try {
      // The keys the hunt groups and attributes by come first (bt,
      // force_reason, force_rule, seq): the daemon stores a record past its
      // column's size with those alone, in this order.
      var pl = {
        phase: phase,
        bt: (window.UNMASK && window.UNMASK.beacon_token) || '',
        // force_reason rides every phase beacon (not just 'load') so the funnel
        // can attribute the whole serve->load->pass chain to the axis that
        // raised it (header / asn / geo / rate_limit / ...), not only counts.
        force_reason: (window.UNMASK && window.UNMASK.force_reason) || 'none',
        // force_rule: the custom rule a custom_rule serve named, echoed the
        // same way so the stats page can break custom_rule down by rule.
        force_rule: (window.UNMASK && window.UNMASK.force_rule) || '',
        // Emission order, stated rather than inferred.  Beacons are separate
        // requests stamped when the server receives them, so two phases sent
        // microseconds apart arrive in whichever order the network chose --
        // and pow_pass/captcha, which leave in the same tick, do invert in
        // production.  elapsed_ms cannot break that tie either: same tick,
        // same millisecond.  A counter can, because it is the one fact only
        // this page knows.  Scoped to one page instance, which is also the
        // scope of a beacon token, so it needs no cross-page uniqueness.
        seq: _bcSeq++,
        ts: Date.now(),
        elapsed_ms: (typeof start !== 'undefined') ? Date.now() - start : null,
        flags: (typeof flags !== 'undefined') ? flags : null,
        reload_count: (function(){
          try { var m=document.cookie.match(/_br=(\d+)/); return m?parseInt(m[1]):0; } catch(e) { return 0; }
        })(),
        orig_path: (window.UNMASK && window.UNMASK.orig_path) || '',
        // The JA4 the page was served to.  The beacon POST rides its own TLS
        // connection whose fingerprint can differ on the same device; echoing
        // the serve-time one lets a single hunt row show the variation.
        serve_ja4: (window.UNMASK && window.UNMASK.serve_ja4) || '',
        ua: navigator.userAgent,
        screen_w: screen.width, screen_h: screen.height,
        viewport_w: window.innerWidth, viewport_h: window.innerHeight,
        device_pixel_ratio: window.devicePixelRatio,
        languages: navigator.languages || null,
        nav_webdriver: !!navigator.webdriver,
        plugins_len: (navigator.plugins && navigator.plugins.length) || 0,
        has_window_chrome: !!window.chrome,
        connection_type: (navigator.connection && navigator.connection.type) || null,
        save_data: (navigator.connection && navigator.connection.saveData) || false,
        cookie_enabled: navigator.cookieEnabled,
        // This page's path, without its query.  A native serve stands at
        // the address the visitor asked for, so the query was the page's
        // own -- a search, a token in a link -- which is not the beacon's
        // to keep; and a long one pushed the record past the size the
        // daemon stores.  Bounded, for the same reason.
        url: _bcClip(location.pathname, 512)
      };
      if (extra) for (var k in extra) pl[k] = extra[k];
      var body = JSON.stringify(pl);
      var url = API_BASE + '/debug';
      // sendBeacon: doesn't block page unload / reload
      if (navigator.sendBeacon) {
        var blob = new Blob([body], {type: 'application/json'});
        navigator.sendBeacon(url, blob);
      } else if (typeof fetch === 'function') {
        ask(url, { method:'POST', body:body, headers:{'Content-Type':'application/json'}, keepalive:true }).catch(function(){});
      }
    } catch(e) {}
  }
  // window.onerror: record exceptions thrown on the challenge page.  Routed
  // through the unified 'error' phase with a kind discriminator.  Other
  // failure paths (ext_render_err / ext_exec_err / ext_unknown_provider)
  // also funnel into 'error' so the server-side allowedPhases set stays
  // small and the funnel SQL doesn't need to enumerate variants.
  //
  // Mobile pages are full of scripts unmask did not ship -- in-app webview
  // bridges, extensions, carrier-injected JS -- and their failures land on
  // this same global hook.  Classify by the reported source so the dashboard
  // can separate "challenge code broke" from that ambient noise:
  //   js_exception : this document (the challenge script, when the page
  //                  carries it) or an /unmask/ asset (the same script as
  //                  a file, /unmask/static/challenge.<hash>.js) -- actionable
  //   js_foreign   : cross-origin "Script error." (browsers mask message and
  //                  filename for foreign scripts), a source that is
  //                  neither this document nor /unmask/*, or this document
  //                  at line 1.  Code an app evaluates into the page from
  //                  outside (WKWebView's evaluateJavaScript: Brave on iOS
  //                  sets window.ethereum.* after every navigation and
  //                  throws where the page has none) is reported against
  //                  the page's own URL from line 1, and line 1 of this
  //                  document is the doctype, never a script
  window.addEventListener('error', function(e){
    try {
      var src = String((e && e.filename) || '');
      var doc = src.split('#')[0] === location.href.split('#')[0];
      var own = src && ((doc && e.lineno > 1) || src.indexOf('/unmask/') !== -1);
      _bcDebug('error', { kind: own ? 'js_exception' : 'js_foreign', error_msg:_bcClip(e && e.message, 300), error_filename:_bcClip(src, 300), error_lineno:e && e.lineno });
    } catch(_){}
  });
  // What stops this script itself.  Its body is one async function: what it
  // throws on the way, in a browser without something it needs, rejects a
  // promise, and the listener above hears nothing of that.  The visitor sat
  // on the spinner, and no report said so.  The .catch at the end of the file
  // brings it here instead of an unhandledrejection listener, which would
  // have to tell this script's failures from every other's and which some of
  // the browsers this is for do not have.
  //
  // The page says what a check that failed says, with the reload; js_stopped
  // is the report, with the line of the first frame of the stack.  (The stack
  // itself names this page's address, query and all.)
  window.__unmaskStopped = function(e){
    var at = /:(\d+):\d+/.exec(String((e && e.stack) || ''));
    _bcDebug('error', { kind: 'js_stopped', error_msg: _bcClip((e && e.message) || e, 300), error_lineno: at ? +at[1] : 0 });
    giveUp('(E-JS)');
  };
  // giveUp: the check goes no further.  In place of the spinner, the card with
  // the text of a check that failed, the code that says why, and the reload.
  function giveUp(code){
    try {
      var gone = ['spinner', 'msg', 'powProgress'];
      for (var i = 0; i < gone.length; i++) {
        var g = document.getElementById(gone[i]);
        if (g) g.style.display = 'none';
      }
      var cap = document.getElementById('captcha');
      cap.style.display = 'block';
      cap.classList.add('show');
      offerReload((t || L.en).error + ' ' + code, ['captchaTitle', 'captchaDesc', 'clickRow', 'mathFallback', 'captchaNote']);
    } catch (_) {}
  }

  // --- i18n ---
  //
  // The L baseline is what visitors see for languages that do NOT yet have
  // a preset translation in the P table (see below).  ja / en land on the
  // P-table presets (friendly / neutral / minimal) via the operator's
  // selection; the 16 other languages currently fall back to the L row.
  // To keep the visitor experience consistent across languages, the L
  // verify wording uses a calm, destination-focused loading message rather
  // than phrasing that made some real users worry their device was
  // compromised.  Title / desc / note / wrong / error were also softened
  // to avoid an accusatory tone.
  var L={
    en:{verify:'Loading {site_name}, just a moment...',title:'Quick check',desc:'Please confirm to continue.',note:'This check protects the site from malicious automated access.',notRobot:"I'm not a robot",wrong:"That didn't go through — please try once more.",error:'Something went wrong. Please try again in a moment.',solveMath:'Please solve this to continue.',enterNum:'Please enter a number.',expired:'This check has expired. Please reload the page to continue.',reload:'Reload',checking:'Verifying...',verified:'Verified',connecting:'Connecting to {site_name}…',subject:'this site',privacy:'Privacy notice',stayed:'If this was a file, your download has started.',started:'Your download has started.',unsent:'Your form has not been sent yet. Please go back and send it again. If its button does not respond, reload that page.',stayBack:'Back to the previous page',stayAgain:'Open it again'},
    ja:{verify:'{site_name} を読み込んでいます。もう少々お待ちください…',title:'アクセス確認',desc:'続行するには\u200bチェックを\u200b入れてください。',note:'ボットによる\u200b不正アクセスから\u200bサイトを\u200b守るための\u200b確認です。',notRobot:'私は\u200bロボットでは\u200bありません',wrong:'もう一度\u200b確認させてください。',error:'うまく\u200bいきませんでした。少し時間を\u200bおいてから\u200bお試しください。',solveMath:'続行するには\u200b足し算の\u200b答えを\u200b入れてください。',enterNum:'数字を\u200b入れてください。',expired:'この確認の\u200b有効期限が\u200b切れました。ページを\u200b読み込み直すと\u200b続けられます。',reload:'読み込み直す',checking:'確認中…',verified:'確認できました',connecting:'{site_name} に接続しています…',subject:'サイト',privacy:'プライバシーについて',stayed:'ファイルの\u200b場合は、ダウンロードが\u200b始まっています。',started:'ダウンロードが\u200b始まりました。',unsent:'フォームは\u200bまだ\u200b送信されていません。前のページに\u200b戻って、\u200bもう一度\u200b送信してください。ボタンが\u200b押せないときは、\u200bそのページを\u200b再読み込みしてください。',stayBack:'前の\u200bページへ\u200b戻る',stayAgain:'もう一度\u200b開く'},
    zh:{verify:'正在加载 {site_name}，请稍候...',title:'快速验证',desc:'请勾选以继续。',note:'此验证用于保护网站免受恶意自动化访问。',notRobot:'我不是机器人',wrong:'请再试一次。',error:'出了点问题，请稍后再试。',solveMath:'请计算下面的算式以继续。',enterNum:'请输入数字。',expired:'此次验证已过期，请重新加载页面以继续。',reload:'重新加载',checking:'正在验证…',verified:'验证通过',connecting:'正在连接到 {site_name}…',subject:'本站',privacy:'隐私声明',stayed:'如果这是文件，下载已经开始。',started:'下载已开始。',unsent:'表单尚未发送。请返回上一页重新发送。如果按钮没有反应，请刷新该页面。',stayBack:'返回上一页',stayAgain:'重新打开'},
    zht:{verify:'正在載入 {site_name}，請稍候...',title:'快速驗證',desc:'請勾選以繼續。',note:'此驗證用於保護網站免受惡意自動化存取。',notRobot:'我不是機器人',wrong:'請再試一次。',error:'發生問題，請稍候再試。',solveMath:'請計算下面的算式以繼續。',enterNum:'請輸入數字。',expired:'此次驗證已過期，請重新載入頁面以繼續。',reload:'重新載入',checking:'正在驗證…',verified:'驗證通過',connecting:'正在連線至 {site_name}…',subject:'本站',privacy:'隱私聲明',stayed:'如果這是檔案，下載已經開始。',started:'下載已開始。',unsent:'表單尚未送出。請返回上一頁重新送出。如果按鈕沒有反應，請重新整理該頁面。',stayBack:'返回上一頁',stayAgain:'重新開啟'},
    ko:{verify:'{site_name} 로딩 중... 잠시만 기다려 주세요',title:'확인',desc:'계속하려면 체크해 주세요.',note:'봇의 악의적인 접근으로부터 사이트를 보호하기 위한 확인입니다.',notRobot:'저는 로봇이 아닙니다',wrong:'다시 한 번 시도해 주세요.',error:'문제가 발생했습니다. 잠시 후 다시 시도해 주세요.',solveMath:'계속하려면 아래 덧셈의 답을 입력해 주세요.',enterNum:'숫자를 입력해 주세요.',expired:'이 확인의 유효 시간이 지났습니다. 페이지를 새로 고치면 계속할 수 있습니다.',reload:'새로 고침',checking:'확인 중…',verified:'확인되었습니다',connecting:'{site_name}에 연결하는 중…',subject:'이 사이트',privacy:'개인정보 처리방침',stayed:'파일인 경우 다운로드가 시작되었습니다.',started:'다운로드가 시작되었습니다.',unsent:'양식이 아직 전송되지 않았습니다. 이전 페이지로 돌아가 다시 보내 주세요. 버튼이 눌리지 않으면 그 페이지를 새로고침해 주세요.',stayBack:'이전 페이지로 돌아가기',stayAgain:'다시 열기'},
    es:{verify:'Cargando {site_name}, un momento...',title:'Verificación rápida',desc:'Confirme para continuar.',notRobot:'No soy un robot',note:'Esta verificación protege el sitio contra accesos automatizados maliciosos.',wrong:'Inténtelo una vez más, por favor.',enterNum:'Introduzca un número.',error:'Algo no funcionó. Inténtelo de nuevo en un momento.',solveMath:'Resuelva esta suma para continuar.',expired:'Esta verificación ha caducado. Recargue la página para continuar.',reload:'Recargar',checking:'Verificando…',verified:'Verificado',connecting:'Conectando con {site_name}…',subject:'este sitio',privacy:'Aviso de privacidad',stayed:'Si era un archivo, la descarga ya ha comenzado.',started:'La descarga ha comenzado.',unsent:'El formulario aún no se ha enviado. Vuelva atrás y envíelo de nuevo. Si el botón no responde, recargue esa página.',stayBack:'Volver a la página anterior',stayAgain:'Abrir de nuevo'},
    pt:{verify:'Carregando {site_name}, um momento...',title:'Verificação rápida',desc:'Confirme para continuar.',notRobot:'Não sou um robô',note:'Esta verificação protege o site contra acessos automatizados mal-intencionados.',wrong:'Tente novamente, por favor.',enterNum:'Digite um número.',error:'Algo deu errado. Tente novamente em um instante.',solveMath:'Resolva esta soma para continuar.',expired:'Esta verificação expirou. Recarregue a página para continuar.',reload:'Recarregar',checking:'Verificando…',verified:'Verificado',connecting:'Conectando a {site_name}…',subject:'este site',privacy:'Aviso de privacidade',stayed:'Se era um arquivo, o download já começou.',started:'O download começou.',unsent:'O formulário ainda não foi enviado. Volte e envie-o novamente. Se o botão não responder, recarregue essa página.',stayBack:'Voltar à página anterior',stayAgain:'Abrir novamente'},
    fr:{verify:'Chargement de {site_name}, un instant...',title:'Vérification rapide',desc:'Confirmez pour continuer.',notRobot:'Je ne suis pas un robot',note:'Cette vérification protège le site contre les accès automatisés malveillants.',wrong:'Veuillez réessayer.',enterNum:'Veuillez entrer un nombre.',error:'Une erreur est survenue. Réessayez dans un instant.',solveMath:'Résolvez cette addition pour continuer.',expired:'Cette vérification a expiré. Rechargez la page pour continuer.',reload:'Recharger',checking:'Vérification…',verified:'Vérifié',connecting:'Connexion à {site_name}…',subject:'ce site',privacy:'Informations sur la confidentialité',stayed:'Si c’était un fichier, le téléchargement a commencé.',started:'Le téléchargement a commencé.',unsent:'Votre formulaire n’a pas encore été envoyé. Revenez en arrière et envoyez-le à nouveau. Si le bouton ne répond pas, rechargez cette page.',stayBack:'Retour à la page précédente',stayAgain:'Ouvrir à nouveau'},
    de:{verify:'{site_name} wird geladen, einen Moment...',title:'Kurze Prüfung',desc:'Bestätigen Sie, um fortzufahren.',notRobot:'Ich bin kein Roboter',note:'Diese Prüfung schützt die Website vor böswilligen automatisierten Zugriffen.',wrong:'Bitte versuchen Sie es erneut.',enterNum:'Bitte geben Sie eine Zahl ein.',error:'Etwas ist schiefgelaufen. Bitte versuchen Sie es gleich noch einmal.',solveMath:'Lösen Sie diese Aufgabe, um fortzufahren.',expired:'Diese Prüfung ist abgelaufen. Laden Sie die Seite neu, um fortzufahren.',reload:'Neu laden',checking:'Wird überprüft…',verified:'Bestätigt',connecting:'{site_name} wird aufgerufen…',subject:'diese Website',privacy:'Datenschutzhinweis',stayed:'Falls es eine Datei war, hat der Download begonnen.',started:'Der Download hat begonnen.',unsent:'Ihr Formular wurde noch nicht gesendet. Gehen Sie zurück und senden Sie es erneut. Wenn die Schaltfläche nicht reagiert, laden Sie jene Seite neu.',stayBack:'Zurück zur vorherigen Seite',stayAgain:'Erneut öffnen'},
    ru:{verify:'Переходим к {site_name}, подождите немного...',title:'Быстрая проверка',desc:'Подтвердите, чтобы продолжить.',notRobot:'Я не робот',note:'Эта проверка защищает сайт от вредоносных автоматических обращений.',wrong:'Попробуйте ещё раз.',enterNum:'Введите число.',error:'Что-то пошло не так. Попробуйте снова через мгновение.',solveMath:'Решите этот пример, чтобы продолжить.',expired:'Срок этой проверки истёк. Перезагрузите страницу, чтобы продолжить.',reload:'Перезагрузить',checking:'Проверка…',verified:'Проверено',connecting:'Подключение к {site_name}…',subject:'сайту',privacy:'Конфиденциальность',stayed:'Если это был файл, загрузка уже началась.',started:'Загрузка началась.',unsent:'Форма ещё не отправлена. Вернитесь назад и отправьте её ещё раз. Если кнопка не реагирует, обновите ту страницу.',stayBack:'Вернуться на предыдущую страницу',stayAgain:'Открыть ещё раз'},
    it:{verify:'Caricamento di {site_name}, un attimo...',title:'Verifica rapida',desc:'Conferma per continuare.',notRobot:'Non sono un robot',note:'Questa verifica protegge il sito dagli accessi automatici dannosi.',wrong:'Riprova, per favore.',enterNum:'Inserisci un numero.',error:'Qualcosa è andato storto. Riprova tra poco.',solveMath:'Risolvi questa somma per continuare.',expired:'Questa verifica è scaduta. Ricarica la pagina per continuare.',reload:'Ricarica',checking:'Verifica in corso…',verified:'Verificato',connecting:'Connessione a {site_name}…',subject:'questo sito',privacy:'Informativa sulla privacy',stayed:'Se era un file, il download è iniziato.',started:'Il download è iniziato.',unsent:'Il modulo non è stato ancora inviato. Torna indietro e invialo di nuovo. Se il pulsante non risponde, ricarica quella pagina.',stayBack:'Torna alla pagina precedente',stayAgain:'Apri di nuovo'},
    tr:{verify:'{site_name} yükleniyor, bir saniye...',title:'Hızlı doğrulama',desc:'Devam etmek için onaylayın.',notRobot:'Robot değilim',note:'Bu doğrulama, siteyi kötü amaçlı otomatik erişime karşı korur.',wrong:'Lütfen tekrar deneyin.',enterNum:'Lütfen bir sayı girin.',error:'Bir şeyler ters gitti. Birazdan tekrar deneyin.',solveMath:'Devam etmek için bu toplamı çözün.',expired:'Bu doğrulamanın süresi doldu. Devam etmek için sayfayı yenileyin.',reload:'Yenile',checking:'Doğrulanıyor…',verified:'Doğrulandı',connecting:'{site_name} ile bağlantı kuruluyor…',subject:'bu site',privacy:'Gizlilik bildirimi',stayed:'Bu bir dosyaysa indirme başladı.',started:'İndirme başladı.',unsent:'Formunuz henüz gönderilmedi. Geri dönüp yeniden gönderin. Düğme yanıt vermezse o sayfayı yenileyin.',stayBack:'Önceki sayfaya dön',stayAgain:'Yeniden aç'},
    pl:{verify:'Wczytujemy {site_name}, chwila...',title:'Szybka weryfikacja',desc:'Potwierdź, aby kontynuować.',notRobot:'Nie jestem robotem',note:'Ta weryfikacja chroni witrynę przed złośliwym zautomatyzowanym dostępem.',wrong:'Spróbuj jeszcze raz.',enterNum:'Proszę wpisać liczbę.',error:'Coś poszło nie tak. Spróbuj ponownie za chwilę.',solveMath:'Rozwiąż to działanie, aby kontynuować.',expired:'Ta weryfikacja wygasła. Odśwież stronę, aby kontynuować.',reload:'Odśwież',checking:'Weryfikacja…',verified:'Zweryfikowano',connecting:'Przechodzimy do {site_name}…',subject:'strony',privacy:'Informacja o prywatności',stayed:'Jeśli to był plik, pobieranie już się rozpoczęło.',started:'Pobieranie się rozpoczęło.',unsent:'Formularz nie został jeszcze wysłany. Wróć i wyślij go ponownie. Jeśli przycisk nie reaguje, odśwież tamtą stronę.',stayBack:'Wróć do poprzedniej strony',stayAgain:'Otwórz ponownie'},
    vi:{verify:'Đang tải {site_name}, một lát...',title:'Kiểm tra nhanh',desc:'Xác nhận để tiếp tục.',notRobot:'Tôi không phải là robot',note:'Bước kiểm tra này bảo vệ trang web khỏi truy cập tự động độc hại.',wrong:'Vui lòng thử lại.',enterNum:'Vui lòng nhập một số.',error:'Đã xảy ra lỗi. Vui lòng thử lại sau giây lát.',solveMath:'Hãy giải phép cộng này để tiếp tục.',expired:'Bước kiểm tra này đã hết hạn. Hãy tải lại trang để tiếp tục.',reload:'Tải lại',checking:'Đang xác minh…',verified:'Đã xác minh',connecting:'Đang kết nối đến {site_name}…',subject:'trang này',privacy:'Thông báo về quyền riêng tư',stayed:'Nếu đây là một tệp, quá trình tải xuống đã bắt đầu.',started:'Quá trình tải xuống đã bắt đầu.',unsent:'Biểu mẫu chưa được gửi. Vui lòng quay lại và gửi lại. Nếu nút không phản hồi, hãy tải lại trang đó.',stayBack:'Quay lại trang trước',stayAgain:'Mở lại'},
    th:{verify:'กำลังโหลด {site_name} สักครู่...',title:'การยืนยันด่วน',desc:'กดยืนยันเพื่อดำเนินการต่อ',notRobot:'ฉันไม่ใช่หุ่นยนต์',note:'การตรวจสอบนี้ช่วยปกป้องเว็บไซต์จากการเข้าถึงอัตโนมัติที่เป็นอันตราย',wrong:'กรุณาลองอีกครั้ง',enterNum:'กรุณาใส่ตัวเลข',error:'เกิดบางอย่างผิดพลาด กรุณาลองใหม่อีกครั้ง',solveMath:'กรุณาตอบผลบวกนี้เพื่อดำเนินการต่อ',expired:'การยืนยันนี้หมดอายุแล้ว กรุณาโหลดหน้านี้ใหม่เพื่อดำเนินการต่อ',reload:'โหลดใหม่',checking:'กำลังตรวจสอบ…',verified:'ยืนยันแล้ว',connecting:'กำลังเชื่อมต่อกับ {site_name}…',subject:'เว็บไซต์นี้',privacy:'ประกาศความเป็นส่วนตัว',stayed:'หากเป็นไฟล์ การดาวน์โหลดได้เริ่มขึ้นแล้ว',started:'การดาวน์โหลดเริ่มขึ้นแล้ว',unsent:'แบบฟอร์มยังไม่ได้ถูกส่ง กรุณาย้อนกลับแล้วส่งอีกครั้ง หากปุ่มไม่ตอบสนอง ให้โหลดหน้านั้นใหม่',stayBack:'กลับไปหน้าก่อนหน้า',stayAgain:'เปิดอีกครั้ง'},
    id:{verify:'Memuat {site_name}, sebentar...',title:'Pemeriksaan cepat',desc:'Konfirmasi untuk melanjutkan.',notRobot:'Saya bukan robot',note:'Pemeriksaan ini melindungi situs dari akses otomatis berbahaya.',wrong:'Silakan coba lagi.',enterNum:'Masukkan angka.',error:'Terjadi kesalahan. Silakan coba lagi sebentar lagi.',solveMath:'Selesaikan penjumlahan ini untuk melanjutkan.',expired:'Pemeriksaan ini telah kedaluwarsa. Muat ulang halaman untuk melanjutkan.',reload:'Muat ulang',checking:'Memverifikasi…',verified:'Terverifikasi',connecting:'Menghubungkan ke {site_name}…',subject:'situs ini',privacy:'Pemberitahuan privasi',stayed:'Jika ini file, unduhan sudah dimulai.',started:'Unduhan sudah dimulai.',unsent:'Formulir belum terkirim. Silakan kembali dan kirim lagi. Jika tombolnya tidak merespons, muat ulang halaman itu.',stayBack:'Kembali ke halaman sebelumnya',stayAgain:'Buka lagi'},
    ar:{verify:'جارٍ تحميل {site_name}، لحظة...',title:'تحقق سريع',desc:'يرجى التأكيد للمتابعة.',notRobot:'أنا لست روبوتًا',note:'هذا التحقق يحمي الموقع من الوصول الآلي الضار.',wrong:'يرجى المحاولة مرة أخرى.',enterNum:'الرجاء إدخال رقم.',error:'حدث خطأ ما. يرجى المحاولة بعد لحظات.',solveMath:'يرجى حل عملية الجمع هذه للمتابعة.',expired:'انتهت صلاحية هذا التحقق. يرجى إعادة تحميل الصفحة للمتابعة.',reload:'إعادة التحميل',checking:'جارٍ التحقق…',verified:'تم التحقق',connecting:'جارٍ الاتصال بـ {site_name}…',subject:'هذا الموقع',privacy:'إشعار الخصوصية',stayed:'إذا كان هذا ملفًا، فقد بدأ التنزيل.',started:'بدأ التنزيل.',unsent:'لم يتم إرسال النموذج بعد. يرجى الرجوع وإرساله مرة أخرى. إذا لم يستجب الزر، فأعد تحميل تلك الصفحة.',stayBack:'العودة إلى الصفحة السابقة',stayAgain:'فتح مرة أخرى'},
    hi:{verify:'{site_name} लोड हो रहा है, एक क्षण...',title:'त्वरित जाँच',desc:'जारी रखने के लिए पुष्टि करें।',notRobot:'मैं रोबोट नहीं हूँ',note:'यह जाँच साइट को दुर्भावनापूर्ण स्वचालित पहुँच से बचाती है।',wrong:'कृपया फिर से प्रयास करें।',enterNum:'कृपया एक संख्या दर्ज करें।',error:'कुछ गलत हो गया। कृपया कुछ देर बाद पुनः प्रयास करें।',solveMath:'जारी रखने के लिए इस जोड़ का उत्तर दें।',expired:'यह जाँच समाप्त हो गई है। जारी रखने के लिए पेज फिर से लोड करें।',reload:'फिर से लोड करें',checking:'सत्यापित किया जा रहा है…',verified:'सत्यापित',connecting:'{site_name} से कनेक्ट हो रहा है…',subject:'साइट',privacy:'गोपनीयता सूचना',stayed:'अगर यह कोई फ़ाइल थी, तो डाउनलोड शुरू हो गया है।',started:'डाउनलोड शुरू हो गया है।',unsent:'फ़ॉर्म अभी तक भेजा नहीं गया है। कृपया वापस जाकर उसे फिर से भेजें। अगर बटन काम न करे, तो उस पेज को रीलोड करें।',stayBack:'पिछले पेज पर वापस जाएँ',stayAgain:'फिर से खोलें'}
  };

  // language detection: preview override -> URL path -> Accept-Language -> English
  function detectLang(){
    // Preview override: the admin theme tab / /admin/test/ pages pass
    // ?_preview_lang=XX so the operator can preview any locale regardless of
    // their own browser language.  Honored only in a preview context; real
    // visitors keep path -> Accept-Language detection unchanged.
    try{
      var pq=new URLSearchParams(location.search);
      // The public test page (/unmask/test/) is opened deliberately by the
      // operator to check the design, so it gets the same preview knobs as the
      // admin one -- otherwise language is the single thing you cannot check
      // there.  It stays gated: /unmask/test/ only exists when the operator has
      // turned public test pages on.
      // This page's own addresses, by where the path begins: served in
      // place of a visitor's page, the path and the query are that page's,
      // and "contains /test/" was true of any page under a /test/ directory.
      var isPrev=(pq.get('_preview')==='1'&&ownPage(location.pathname))
        ||/^\/unmask\/(admin\/)?test\//.test(location.pathname);
      var pl=pq.get('_preview_lang');
      if(isPrev&&pl&&L[pl])return pl;
    }catch(_){}
    // The languages the browser asks for, in its order, that this page
    // speaks: zh-TW, zh-Hant -> zht, zh-CN, zh-Hans -> zh.
    var nl=navigator.languages,want=[];
    if(!nl||!nl.length)nl=[navigator.language||navigator.userLanguage||'en'];
    for(var i=0;i<nl.length;i++){
      var tag=String(nl[i]).toLowerCase(),code=tag.split('-')[0];
      if(code==='zh'&&/tw|hant|hk|mo/.test(tag))code='zht';
      if(L[code])want.push(code);
    }
    // A site that keeps its languages in the path (/ja/..., /en/...) is read
    // in the one the visitor is on -- by someone who reads it: /id/1234 is a
    // number and /it/ a department, and the page came up in Indonesian or
    // Italian for a visitor who knows neither.
    var m=location.pathname.match(/^\/(en|ja|zh|zht|ko|es|pt|fr|de|ru|it|tr|pl|vi|th|id|ar|hi)\//);
    if(m&&want.indexOf(m[1])>=0)return m[1];
    return want[0]||'en';
  }

  var lang=detectLang();
  var t=L[lang]||L.en;

  // The site name in a sentence of the copy.  The Japanese and Chinese
  // sentences have a space beside {site_name}, to set off a name in Latin
  // letters.  Beside a name in their own characters -- the default for a site
  // that has set none is one -- the space is a gap in the middle of the
  // sentence, so a mark the line may break at (U+200B) stands there instead.
  // The settings page shows its samples the same way (settings.html).
  function withSiteName(s, name) {
    var own = /[\u3040-\u30ff\u3400-\u9fff\uf900-\ufaff]/;
    function gap(space, a, b) { return space && own.test(a) && own.test(b) ? '\u200b' : space; }
    return s.replace(/(.?)( ?)\{site_name\}( ?)(?=(.?))/g, function (_, before, l, r, after) {
      return before + gap(l, before, name.charAt(0)) + name + gap(r, name.charAt(name.length - 1), after);
    });
  }

  // --- branding: copy preset + site name + logo/footer ----------------
  //
  // Operators pick a preset in the admin panel; the visitor sees the same
  // preset text translated into their own language.  All 18 languages have
  // friendly / neutral / minimal entries so preset switching is honoured
  // regardless of the visitor's locale.
  //
  // {site_name} in any preset / L string is replaced with the configured
  // site name, or a localized default ("サイト" / "this site") when not
  // configured.
  var P={
    friendly:{
      en:{verify:'Loading {site_name}, just a moment...',title:'Quick check',desc:'Please confirm to continue.',note:'This check protects the site from malicious automated access.'},
      ja:{verify:'{site_name} を読み込んでいます。もう少々お待ちください…',title:'アクセス確認',desc:'続行するには\u200bチェックを\u200b入れてください。',note:'ボットによる\u200b不正アクセスから\u200bサイトを\u200b守るための\u200b確認です。'},
      zh:{verify:'正在加载 {site_name}，请稍候...',title:'快速验证',desc:'请勾选以继续。',note:'此验证用于保护网站免受恶意自动化访问。'},
      zht:{verify:'正在載入 {site_name}，請稍候...',title:'快速驗證',desc:'請勾選以繼續。',note:'此驗證用於保護網站免受惡意自動化存取。'},
      ko:{verify:'{site_name} 로딩 중... 잠시만 기다려 주세요',title:'확인',desc:'계속하려면 체크해 주세요.',note:'봇의 악의적인 접근으로부터 사이트를 보호하기 위한 확인입니다.'},
      es:{verify:'Cargando {site_name}, un momento...',title:'Verificación rápida',desc:'Confirme para continuar.',note:'Esta verificación protege el sitio contra accesos automatizados maliciosos.'},
      pt:{verify:'Carregando {site_name}, um momento...',title:'Verificação rápida',desc:'Confirme para continuar.',note:'Esta verificação protege o site contra acessos automatizados mal-intencionados.'},
      fr:{verify:'Chargement de {site_name}, un instant...',title:'Vérification rapide',desc:'Confirmez pour continuer.',note:'Cette vérification protège le site contre les accès automatisés malveillants.'},
      de:{verify:'{site_name} wird geladen, einen Moment...',title:'Kurze Prüfung',desc:'Bestätigen Sie, um fortzufahren.',note:'Diese Prüfung schützt die Website vor böswilligen automatisierten Zugriffen.'},
      ru:{verify:'Переходим к {site_name}, подождите немного...',title:'Быстрая проверка',desc:'Подтвердите, чтобы продолжить.',note:'Эта проверка защищает сайт от вредоносных автоматических обращений.'},
      it:{verify:'Caricamento di {site_name}, un attimo...',title:'Verifica rapida',desc:'Conferma per continuare.',note:'Questa verifica protegge il sito dagli accessi automatici dannosi.'},
      tr:{verify:'{site_name} yükleniyor, bir saniye...',title:'Hızlı doğrulama',desc:'Devam etmek için onaylayın.',note:'Bu doğrulama, siteyi kötü amaçlı otomatik erişime karşı korur.'},
      pl:{verify:'Wczytujemy {site_name}, chwila...',title:'Szybka weryfikacja',desc:'Potwierdź, aby kontynuować.',note:'Ta weryfikacja chroni witrynę przed złośliwym zautomatyzowanym dostępem.'},
      vi:{verify:'Đang tải {site_name}, một lát...',title:'Kiểm tra nhanh',desc:'Xác nhận để tiếp tục.',note:'Bước kiểm tra này bảo vệ trang web khỏi truy cập tự động độc hại.'},
      th:{verify:'กำลังโหลด {site_name} สักครู่...',title:'การยืนยันด่วน',desc:'กดยืนยันเพื่อดำเนินการต่อ',note:'การตรวจสอบนี้ช่วยปกป้องเว็บไซต์จากการเข้าถึงอัตโนมัติที่เป็นอันตราย'},
      id:{verify:'Memuat {site_name}, sebentar...',title:'Pemeriksaan cepat',desc:'Konfirmasi untuk melanjutkan.',note:'Pemeriksaan ini melindungi situs dari akses otomatis berbahaya.'},
      ar:{verify:'جارٍ تحميل {site_name}، لحظة...',title:'تحقق سريع',desc:'يرجى التأكيد للمتابعة.',note:'هذا التحقق يحمي الموقع من الوصول الآلي الضار.'},
      hi:{verify:'{site_name} लोड हो रहा है, एक क्षण...',title:'त्वरित जाँच',desc:'जारी रखने के लिए पुष्टि करें।',note:'यह जाँच साइट को दुर्भावनापूर्ण स्वचालित पहुँच से बचाती है।'}
    },
    neutral:{
      en:{verify:'Verifying your access to {site_name}, please wait...',title:'Security check',desc:'Please confirm to continue.',note:'This check protects against automated access.'},
      ja:{verify:'{site_name} へのアクセスを\u200b確認しています。しばらくお待ちください…',title:'セキュリティ確認',desc:'続行するには\u200bチェックを\u200b入れてください。',note:'自動アクセスを\u200b防ぐための\u200b確認です。'},
      zh:{verify:'正在验证您对 {site_name} 的访问，请稍候...',title:'安全验证',desc:'请勾选以继续。',note:'此验证可防止自动化访问。'},
      zht:{verify:'正在驗證您對 {site_name} 的存取，請稍候...',title:'安全驗證',desc:'請勾選以繼續。',note:'此驗證可防止自動化存取。'},
      ko:{verify:'{site_name}에 대한 액세스를 확인하고 있습니다. 잠시만 기다려 주세요...',title:'보안 확인',desc:'계속하려면 체크해 주세요.',note:'자동화된 접근을 막기 위한 확인입니다.'},
      es:{verify:'Verificando tu acceso a {site_name}, espera un momento...',title:'Verificación de seguridad',desc:'Confirme para continuar.',note:'Esta verificación protege contra accesos automatizados.'},
      pt:{verify:'Verificando seu acesso a {site_name}, aguarde um momento...',title:'Verificação de segurança',desc:'Confirme para continuar.',note:'Esta verificação protege contra acessos automatizados.'},
      fr:{verify:'Vérification de votre accès à {site_name}, patientez un instant...',title:'Vérification de sécurité',desc:'Confirmez pour continuer.',note:'Cette vérification protège contre les accès automatisés.'},
      de:{verify:'Ihr Zugriff auf {site_name} wird überprüft, einen Moment...',title:'Sicherheitsprüfung',desc:'Bestätigen Sie, um fortzufahren.',note:'Diese Prüfung schützt vor automatisierten Zugriffen.'},
      ru:{verify:'Проверяем ваш доступ к {site_name}, подождите...',title:'Проверка безопасности',desc:'Подтвердите, чтобы продолжить.',note:'Эта проверка защищает от автоматических обращений.'},
      it:{verify:'Verifica del tuo accesso a {site_name}, attendi un momento...',title:'Verifica di sicurezza',desc:'Conferma per continuare.',note:'Questa verifica protegge dagli accessi automatici.'},
      tr:{verify:'{site_name} erişiminiz doğrulanıyor, lütfen bekleyin...',title:'Güvenlik doğrulaması',desc:'Devam etmek için onaylayın.',note:'Bu doğrulama otomatik erişime karşı koruma sağlar.'},
      pl:{verify:'Weryfikujemy Twój dostęp do {site_name}, proszę czekać...',title:'Weryfikacja bezpieczeństwa',desc:'Potwierdź, aby kontynuować.',note:'Ta weryfikacja chroni przed zautomatyzowanym dostępem.'},
      vi:{verify:'Đang xác minh quyền truy cập của bạn vào {site_name}, vui lòng chờ...',title:'Kiểm tra bảo mật',desc:'Xác nhận để tiếp tục.',note:'Bước kiểm tra này giúp chặn truy cập tự động.'},
      th:{verify:'กำลังตรวจสอบการเข้าถึง {site_name} ของคุณ กรุณารอสักครู่...',title:'การตรวจสอบความปลอดภัย',desc:'กดยืนยันเพื่อดำเนินการต่อ',note:'การตรวจสอบนี้ป้องกันการเข้าถึงอัตโนมัติ'},
      id:{verify:'Memverifikasi akses Anda ke {site_name}, mohon tunggu...',title:'Pemeriksaan keamanan',desc:'Konfirmasi untuk melanjutkan.',note:'Pemeriksaan ini melindungi dari akses otomatis.'},
      ar:{verify:'جارٍ التحقق من وصولك إلى {site_name}، يرجى الانتظار...',title:'تحقق أمني',desc:'يرجى التأكيد للمتابعة.',note:'هذا التحقق يحمي من الوصول الآلي.'},
      hi:{verify:'{site_name} तक आपकी पहुँच की पुष्टि की जा रही है, कृपया प्रतीक्षा करें...',title:'सुरक्षा जाँच',desc:'जारी रखने के लिए पुष्टि करें।',note:'यह जाँच स्वचालित पहुँच से सुरक्षा करती है।'}
    },
    minimal:{
      en:{verify:'Connecting to {site_name}...',title:'Connecting',desc:'Please confirm to continue.',note:''},
      ja:{verify:'{site_name} に接続中…',title:'接続中',desc:'続行するには\u200bチェックを\u200b入れてください。',note:''},
      zh:{verify:'正在连接到 {site_name}...',title:'正在连接',desc:'请勾选以继续。',note:''},
      zht:{verify:'正在連線至 {site_name}...',title:'正在連線',desc:'請勾選以繼續。',note:''},
      ko:{verify:'{site_name}에 연결 중...',title:'연결 중',desc:'계속하려면 체크해 주세요.',note:''},
      es:{verify:'Conectando con {site_name}...',title:'Conectando',desc:'Confirme para continuar.',note:''},
      pt:{verify:'Conectando a {site_name}...',title:'Conectando',desc:'Confirme para continuar.',note:''},
      fr:{verify:'Connexion à {site_name}...',title:'Connexion',desc:'Confirmez pour continuer.',note:''},
      de:{verify:'{site_name} wird aufgerufen...',title:'Verbindung',desc:'Bestätigen Sie, um fortzufahren.',note:''},
      ru:{verify:'Подключение к {site_name}...',title:'Подключение',desc:'Подтвердите, чтобы продолжить.',note:''},
      it:{verify:'Connessione a {site_name}...',title:'Connessione',desc:'Conferma per continuare.',note:''},
      tr:{verify:'{site_name} adresine bağlanılıyor...',title:'Bağlanıyor',desc:'Devam etmek için onaylayın.',note:''},
      pl:{verify:'Przechodzimy do {site_name}...',title:'Łączenie',desc:'Potwierdź, aby kontynuować.',note:''},
      vi:{verify:'Đang kết nối tới {site_name}...',title:'Đang kết nối',desc:'Xác nhận để tiếp tục.',note:''},
      th:{verify:'กำลังเชื่อมต่อกับ {site_name}...',title:'กำลังเชื่อมต่อ',desc:'กดยืนยันเพื่อดำเนินการต่อ',note:''},
      id:{verify:'Menghubungkan ke {site_name}...',title:'Menghubungkan',desc:'Konfirmasi untuk melanjutkan.',note:''},
      ar:{verify:'جارٍ الاتصال بـ {site_name}...',title:'جارٍ الاتصال',desc:'يرجى التأكيد للمتابعة.',note:''},
      hi:{verify:'{site_name} से कनेक्ट हो रहा है...',title:'कनेक्ट हो रहा है',desc:'जारी रखने के लिए पुष्टि करें।',note:''}
    }
  };
  var brand=(window.UNMASK&&window.UNMASK.brand)||null;
  // Admin "live preview" overrides: the branding panel links to
  // /admin/test/force-* with ?_preview_preset=X (and optionally
  // ?_preview_site_name=...); the theme cards' iframes use the same params
  // with ?_preview=1 on /unmask/challenge/.  Honour the override when EITHER
  // path is admin-auth-gated (/admin/test/) OR _preview=1 is set on the
  // challenge route (the latter is rendered with `pointer-events:none` inside
  // an admin iframe and only paints text -- no real bypass).  Public visitors
  // hitting /unmask/challenge/ without _preview=1 cannot inject a preset.
  try {
    var qs = new URLSearchParams(location.search);
    // The login's test pages, by where the path begins.  "Contains
    // /admin/test/" was true of a visitor's page under such a directory,
    // and the challenge served in its place then took its site name and
    // footer from the link's query.
    var isAdminTest = /^\/unmask\/admin\/test\//.test(location.pathname);
    // _preview=1 is reachable without auth, so a phishing link
    // (/unmask/challenge/?_preview=1&_preview_site_name=...) could rewrite the
    // page's site name / footer.  Gate the free-text override on a same-origin
    // /admin/ referrer: the theme-tab iframe carries it, a victim-facing link
    // does not (M-C1).  /admin/test/ stays trusted via isAdminTest (auth path).
    var isIframePreview = qs.get('_preview') === '1' && ownPage(location.pathname) && (function () {
      try {
        var ref = new URL(document.referrer);
        return ref.origin === location.origin && ref.pathname.indexOf('/unmask/admin/') === 0;
      } catch (e) { return false; }
    })();
    if (isAdminTest || isIframePreview) {
      var qp  = qs.get('_preview_preset');
      var qs2 = qs.get('_preview_site_name');
      var qs3 = qs.get('_preview_footer_text');
      var qs4 = qs.get('_preview_logo_height');
      if ((qp && P[qp]) || qs2 != null || qs3 != null || qs4 != null) {
        if (!brand) brand = {};
        if (qp && P[qp]) brand.copy_preset = qp;
        if (qs2 != null) brand.site_name = qs2;
        if (qs3 != null) brand.footer_text = qs3;
        if (qs4 != null) brand.logo_height = parseInt(qs4, 10) || 0;
      }
    }
  } catch (_) {}
  if(brand&&brand.copy_preset&&P[brand.copy_preset]&&P[brand.copy_preset][lang]){
    var pv=P[brand.copy_preset][lang];
    // Shallow-merge: preset fields override the L baseline; notRobot /
    // wrong / error stay from L (= operator does not customize them).
    var merged={};
    for(var lk in t){ if(t.hasOwnProperty(lk)) merged[lk]=t[lk]; }
    for(var pk in pv){ if(pv.hasOwnProperty(pk)) merged[pk]=pv[pk]; }
    t=merged;
  }
  // {site_name} substitution.  Run on every string in t so a preset can put
  // the placeholder in any field; non-string entries (= none today) skipped.
  var subject=(brand&&brand.site_name)?brand.site_name:(t.subject||'this site');
  for(var sk in t){
    if(typeof t[sk]==='string') t[sk]=withSiteName(t[sk], subject);
  }
  // Apply brand DOM (logo / footer).  Site name lives only in the copy
  // ({site_name} substitution above) and as the logo's alt text -- a
  // visible name line below the logo was redundant with the logo image
  // itself.  Each element is hidden by default in challenge.html and only
  // shown when the corresponding brand field is set, so layouts without
  // branding don't shift.
  if(brand){
    var bhead=document.getElementById('brand-head');
    var blogo=document.getElementById('brand-logo');
    var bfoot=document.getElementById('brand-foot');
    if(brand.logo_url&&blogo){
      blogo.src=brand.logo_url;
      blogo.alt=brand.site_name||'';
      // A set height pins the rendered size (width follows); unset leaves
      // the image at its own pixel size within the page's caps.
      if(brand.logo_height>0){blogo.style.height=brand.logo_height+'px';blogo.style.width='auto';}
      blogo.style.display='';
      if(bhead) bhead.style.display='';
    }
    if(brand.footer_text&&bfoot){
      bfoot.textContent=brand.footer_text;
      bfoot.style.display='';
    }
  }

  // set the html lang and dir attributes, and the tab's title: the HTML's
  // own is English, and a screen reader says it first.
  document.documentElement.lang=lang==='zht'?'zh-Hant':lang;
  if(lang==='ar')document.documentElement.dir='rtl';
  if(t.title)document.title=t.title;

  // "protected by unmask" credit: point a Japanese visitor at the Japanese
  // landing page.  The credit is the one link out of the challenge, and it sent
  // every locale to the English root -- a visitor who just read a Japanese
  // challenge landed on English copy.  Only /ja/ exists on the site; the other
  // 17 locales keep the root.  The LABEL stays English (it is the brand mark).
  //
  // Deferred to DOMContentLoaded on purpose: the credit <aside> sits AFTER this
  // script in the document.  Where ServeChallenge puts the script inside the
  // page, it stands in place of its `defer`-ed <script src> tag -- which
  // drops the defer, so this code runs synchronously while the aside does not
  // exist yet, and querying it here directly would silently no-op.  As a
  // file the script keeps its defer and runs with the document parsed: the
  // readyState test below covers both.
  if(lang==='ja'){
    var pointCreditToJa=function(){
      var credit=document.querySelector('.unmask-credit a');
      if(credit)credit.href='https://unmask.sh/ja/';
    };
    if(document.readyState==='loading'){
      document.addEventListener('DOMContentLoaded',pointCreditToJa);
    }else{
      pointCreditToJa();
    }
  }

  // set initial text
  document.getElementById('msg').textContent=t.verify;

  // Freeze the message box at whatever height its FIRST line count needs, so a
  // later, shorter line cannot shrink it.  The body is centred vertically, so
  // any change in this element's height moves everything -- spinner, card, and
  // the operator's logo above it.  Measured before this: switching to the
  // connecting line drops the box from two rendered lines to one (48px -> 24px)
  // and shifts the spinner 19px on a desktop viewport.  That jump was always
  // there; the display hold is what gives a visitor time to see it.
  //
  // Measured rather than hard-coded: the line count depends on the viewport and
  // on the locale's own wording, so a fixed rem value would be right for
  // Japanese at 1280px and wrong everywhere else.  min-height only sets a
  // floor, so a rotation that needs MORE lines still grows normally.
  try {
    var _m0 = document.getElementById('msg');
    var _h0 = _m0 && _m0.getBoundingClientRect().height;
    if (_h0 > 0) { _m0.style.minHeight = _h0 + 'px'; }
  } catch (_) {}

  // ============================================================
  // _preview=1 / admin theme cards: stop here.  Setup has run far enough
  // to paint the brand (logo / site name / footer / preset text); skip
  // behavioral listeners, PoW, CAPTCHA, debug beacons, and the redirect
  // back to orig.  See the early-return comment at the top of the IIFE.
  // ============================================================
  if (window.UNMASK && window.UNMASK._preview) return;

  var start=Date.now();
  var captchaToken='';
  var captchaCt='';
  // The proof-of-work this page solved before it showed the CAPTCHA, in the
  // cookie's form.  A chain that runs the proof-of-work first mints no pass
  // until the CAPTCHA is cleared, so the proof is not in the cookie jar; it
  // rides the verify instead, and the daemon takes no CAPTCHA answer for such
  // a chain without it.  Empty on the captcha_only chain, which owes none.
  var powProof='';

  // --- behavioral signal collection ---
  // On checkbox click, send this sig to the server which makes the bot decision.
  var sig = {
    mouseTrail: [],   // [[clientX, clientY, t_ms], ...] capped at 200 points
    untrusted: false, // any input event the page dispatched to itself
    maxTouchPoints: (navigator.maxTouchPoints || 0),
    scrolls:    [],   // [[scrollY, t_ms], ...] capped at 50 points
    keys:       0,
    hasMouseEvents: false,
    hasTouchEvents: false,
    windowSize: [window.innerWidth || 0, window.innerHeight || 0],
    screenSize: [(screen && screen.width) || 0, (screen && screen.height) || 0],
    loadAt:     0,    // time showCaptcha was called (= performance.now())
  };

  // isTrusted: the browser sets it, a page cannot.  An event the page
  // dispatched to itself says so here, which is the cheapest automation tell
  // there is and one a real visitor never trips.
  function noteTrust(e){ if (e && e.isTrusted === false) sig.untrusted = true; }
  document.addEventListener('click', noteTrust, true);
  document.addEventListener('touchstart', noteTrust, true);
  document.addEventListener('mousemove', function(e){
    noteTrust(e);
    sig.hasMouseEvents = true;
    if (sig.mouseTrail.length < 200) {
      sig.mouseTrail.push([Math.round(e.clientX), Math.round(e.clientY), Math.round(performance.now())]);
    }
  });
  document.addEventListener('touchstart', function(){ sig.hasTouchEvents = true; });
  document.addEventListener('keydown', function(e){ noteTrust(e); sig.keys++; });
  document.addEventListener('scroll', function(){
    if (sig.scrolls.length < 50) sig.scrolls.push([window.scrollY || 0, Math.round(performance.now())]);
  });

  // --- function definitions (placed before any early return) ---
  function showCaptcha(why){
    // why: which decision put this CAPTCHA on screen.  "chain" = the operator
    // asked for captcha_only, "pow_then_captcha" = the configured chain's
    // second leg, "flags_retry" = the client tripped the bot-flag threshold
    // AND had already retried, which is a page-side escalation the server
    // cannot see at serve time.  Recorded on every path so a CAPTCHA never
    // has to be explained by inference from the timeline.
    var capReason = why || 'unknown';
    revealNow(); // a screen that needs interaction is never withheld
    document.getElementById('spinner').style.display='none';
    document.getElementById('msg').style.display='none';
    // Collapse the PoW progress bar's reserved box (height + .6em/1em margins) so
    // the CAPTCHA card doesn't sit under an empty gap where the spinner/bar were.
    var pp=document.getElementById('powProgress'); if(pp) pp.style.display='none';
    var cap=document.getElementById('captcha');
    cap.style.display='block';
    // Trigger the fade-in / slide-up transition next frame (= must paint at
    // the initial opacity/transform first, then flip to .show, otherwise the
    // browser collapses the two state changes and the animation never runs).
    requestAnimationFrame(function(){ cap.classList.add('show'); });
    document.getElementById('captchaTitle').textContent=t.title;
    document.getElementById('captchaDesc').textContent=t.desc;
    var noteEl=document.getElementById('captchaNote');
    // Empty note (= the "minimal" preset removes the note string) hides the
    // element entirely instead of leaving a blank line where it used to be.
    // The site's privacy notice, when the operator named one (branding
    // privacy_url), is linked after the note -- or alone, for a preset
    // without a note -- so a visitor can read what this check collects.
    var privacyURL=(brand&&brand.privacy_url)||'';
    noteEl.textContent=t.note||'';
    if(privacyURL){
      if(t.note) noteEl.appendChild(document.createTextNode(' '));
      var pa=document.createElement('a');
      pa.href=privacyURL; pa.target='_blank'; pa.rel='noopener';
      pa.textContent=t.privacy||'Privacy notice';
      noteEl.appendChild(pa);
    }
    noteEl.style.display=(t.note||privacyURL)?'':'none';
    document.getElementById('notRobotLabel').textContent = t.notRobot || "I'm not a robot";
    sig.loadAt = performance.now();
    captchaToken = String(Math.random()).slice(2) + '.' + Math.round(performance.now());

    // if a 3rd-party CAPTCHA provider is configured, hide the built-in checkbox and show the widget.
    var ext = window.UNMASK && window.UNMASK.captcha;
    if (ext && ext.provider && ext.site_key) {
      document.getElementById('clickRow').style.display='none';
      mountExternalCaptcha(ext.provider, ext.site_key);
      _bcDebug('captcha', { provider: ext.provider, cap_reason: capReason });
      return;
    }

    var cb = document.getElementById('notRobot');
    // Start from unchecked, whatever the browser handed us.  Form state is
    // restored on a reload and on a Back navigation, and a restored tick fires
    // no change event -- so the visitor met an already-ticked box that did
    // nothing until they unticked and reticked it (reported from a
    // production install, 2026-09-09).  autocomplete="off" on the input asks the browser not to
    // restore; this clears it if it did anyway.  disabled is cleared too: it is
    // set while a verify is in flight, and a restored page must not start there.
    cb.checked = false;
    cb.disabled = false;
    cb.addEventListener('change', function(){
      if (!cb.checked) return;
      cb.disabled = true;
      submitClick();
    });
    // Take the keyboard to the one control there is.  The card appeared
    // without any navigation, so nothing told a screen reader about it;
    // focusing the box announces its label.  focus() dispatches no input
    // event, so the behavioral signal (isTrusted, the trail) is untouched.
    // preventScroll: the card is centred already, and a scroll here would
    // register as a scroll the visitor did not make.
    try { cb.focus({ preventScroll: true }); } catch (_) { try { cb.focus(); } catch (__) {} }
    armCTExpiry();
    _bcDebug('captcha', { cap_reason: capReason });
  }

  // --- 3rd party CAPTCHA widget mount ---
  // Turnstile / hCaptcha hand the token to a callback.  reCAPTCHA v3 is invisible
  // and needs execute() at render time to fetch the token.
  //
  // extReset asks the mounted widget for another token, where the provider
  // has such a thing (Turnstile and hCaptcha reset to their unsolved state;
  // reCAPTCHA v3 has no widget and nothing to redo).  extRefused counts the
  // tokens of this page that did not get through.
  var extReset = null;
  var extRefused = 0;

  // The provider's token did not get the visitor through: the daemon refused
  // it, could not reach the provider, or was not reached itself.  The token
  // is spent either way and the widget still shows its tick, so the card had
  // nothing left to click -- the visitor's one move was the browser's own
  // reload, which nothing on the page named.  A widget that can be reset is
  // reset, twice at most, and the visitor solves it again; after that, and
  // where there is nothing to reset, the card offers the reload.
  function providerRetry(msg){
    extRefused++;
    if (extReset && extRefused <= 2) {
      showError(msg);
      try { extReset(); return; } catch (_) {}
    }
    offerReload(msg);
  }

  // offerReload puts msg on the card with a button that reloads the page
  // for a fresh challenge -- the block the expired check uses, without its
  // automatic reload -- in place of what the card asked for, also.
  function offerReload(msg, also){
    revealNow();
    var hide = ['extCaptcha', 'errMsg', 'captchaBusy'].concat(also || []);
    for (var i = 0; i < hide.length; i++) {
      var h = document.getElementById(hide[i]);
      if (h) h.style.display = 'none';
    }
    var box = document.getElementById('ctExpired');
    var line = document.getElementById('ctExpiredMsg');
    var btn = document.getElementById('ctExpiredReload');
    if (!(box && line && btn)) {
      // An operator's overlay copy of challenge.html from before the block
      // existed: the error line carries the text.
      showError(msg);
      return;
    }
    line.textContent = msg;
    btn.textContent = t.reload || 'Reload';
    btn.onclick = function(){
      try { window.__unmaskReloading = true; } catch (_) {}
      location.reload();
    };
    box.style.display = 'block';
  }

  function mountExternalCaptcha(provider, siteKey){
    var mount = document.getElementById('extCaptcha');
    mount.style.display='block';
    mount.innerHTML='';
    // Loading spinner shown from now until the provider's widget iframe is
    // actually in the DOM.  Both the provider script download AND the widget's
    // own challenge fetch can take several seconds; clearing on script-load
    // alone leaves a multi-second blank box that reads as broken.  The provider
    // mounts into a separate child (`widget`) so the spinner can persist until
    // its iframe appears -- then the widget's own loading UI takes over.
    var spin = document.createElement('div');
    spin.className='spinner';
    spin.style.cssText='width:28px;height:28px;border-width:3px;margin:.2em auto';
    var widget = document.createElement('div');
    mount.appendChild(spin); mount.appendChild(widget);
    function stopSpin(){ if (spin.parentNode) spin.parentNode.removeChild(spin); }
    // The wait for the provider: ten seconds for its script, from the moment
    // the tag is added, then ten for what it shows (reCAPTCHA v3, which shows
    // nothing, for its token).  The watch used to begin when the script called
    // back, which one that never arrives does not do: blocked by an extension
    // or a filter, or out of reach from where the visitor is, it left the card
    // on its spinner for good, with nothing to press and no report.
    //
    // came() is the script calling back, or the token.  After ten seconds the
    // card has offered the reload by then, but the page has gone on waiting:
    // on a slow line what arrives late is used, and takes the message's place.
    var timer = 0, failed = false;
    function waitFor(kind){ clearTimeout(timer); timer = setTimeout(extFail(kind), 10000); }
    function came(){
      clearTimeout(timer);
      if (!failed) return;
      failed = false;
      var said = ['ctExpired', 'errMsg'];
      for (var i = 0; i < said.length; i++) {
        var el = document.getElementById(said[i]);
        if (el) el.style.display = 'none';
      }
      mount.insertBefore(spin, widget);
      mount.style.display = 'block';
    }
    function spinUntilWidget(){
      // Clear our spinner once the provider's own widget box is visible (its own
      // "verifying" UI then takes over).  Detect this with a ResizeObserver on
      // the mount child -- NOT a MutationObserver: the provider renders into a
      // shadow DOM / cross-origin iframe whose internal changes never reach a
      // MutationObserver (or querySelector) on the host, but the host's SIZE
      // change when the widget paints does.  Avoids a blank gap, a stuck double
      // spinner, AND a false error while the widget is actually showing.
      function visible(){ return widget.getBoundingClientRect().height > 8; }
      clearTimeout(timer);
      timer = setTimeout(function(){ if (!visible()) extFail('ext_load_timeout')(); }, 10000);
      function onShown(){ stopSpin(); clearTimeout(timer); }
      if (typeof ResizeObserver !== 'undefined') {
        var ro = new ResizeObserver(function(){ if (visible()) { ro.disconnect(); onShown(); } });
        ro.observe(widget);
      } else {
        var iv = setInterval(function(){ if (visible()) { clearInterval(iv); onShown(); } }, 150);
      }
    }
    // error / timeout: external widgets can fail silently (= provider key not
    // enabled for this domain, network blocked, script blocked).  Surface it
    // instead of leaving a blank/stuck box the visitor cannot act on.
    // The widget is gone after this, so the card offers the reload.  Once: a
    // widget may go on calling its error callback, and a script that was given
    // up on may still report that it did not load.
    function extFail(kind){
      return function(e){
        clearTimeout(timer);
        if (failed) return;
        failed = true;
        stopSpin(); widget.innerHTML=''; extReset = null;
        offerReload(t.error + ' (E-WIDGET)');
        // error_msg is what the statistics' list of errors shows of a report.
        var why = e===undefined ? '' : String(e);
        _bcDebug('error', { kind:kind, provider:provider, error:why, error_msg:_bcClip(provider + ': ' + kind + (why ? ' (' + why + ')' : ''), 300) });
      };
    }
    function done(token){ submitProviderToken(token); }
    // load: the provider's script, watched from here on.
    function load(src){
      waitFor('ext_script_timeout');
      injectScript(src, function(){ extFail('ext_script_err')(); });
    }
    if (provider === 'turnstile') {
      window._unmaskTurnstileCb = function(){
        came();
        try {
          spinUntilWidget();
          var tsId = window.turnstile.render(widget, { sitekey: siteKey, callback: done, 'error-callback': extFail('ext_error_cb'), 'timeout-callback': extFail('ext_timeout_cb') });
          extReset = function(){ window.turnstile.reset(tsId); };
        }
        catch(e){ extFail('ext_render_err')(e); }
      };
      load('https://challenges.cloudflare.com/turnstile/v0/api.js?onload=_unmaskTurnstileCb&render=explicit');
    } else if (provider === 'hcaptcha') {
      window._unmaskHcaptchaCb = function(){
        came();
        try {
          spinUntilWidget();
          var hcId = window.hcaptcha.render(widget, { sitekey: siteKey, callback: done, 'error-callback': extFail('ext_error_cb') });
          extReset = function(){ window.hcaptcha.reset(hcId); };
        }
        catch(e){ extFail('ext_render_err')(e); }
      };
      load('https://js.hcaptcha.com/1/api.js?onload=_unmaskHcaptchaCb&render=explicit');
    } else if (provider === 'recaptcha') {
      // v3 invisible: no widget iframe, so keep the spinner until the token
      // resolves (or fails) -- there is nothing else for the visitor to see.
      window._unmaskRecaptchaCb = function(){
        came();
        waitFor('ext_exec_timeout');
        try {
          window.grecaptcha.ready(function(){
            window.grecaptcha.execute(siteKey, { action: 'unmask' }).then(function(tok){ came(); stopSpin(); done(tok); }).catch(extFail('ext_exec_err'));
          });
        } catch(e){ extFail('ext_render_err')(e); }
      };
      load('https://www.google.com/recaptcha/api.js?render=' + encodeURIComponent(siteKey) + '&onload=_unmaskRecaptchaCb');
    } else {
      extFail('ext_unknown_provider')();
    }
  }

  // onfail: the script did not load.  Blocked, unreachable or refused, it is
  // told to its own tag and to nobody else.
  function injectScript(src, onfail){
    var s = document.createElement('script');
    s.src = src; s.async = true; s.defer = true;
    s.onerror = onfail;
    // The page's Content-Security-Policy names the provider's origin and
    // this serve's nonce; the tag carries the nonce too, for a policy
    // that allows scripts by nonce alone.
    var nonce = (window.UNMASK && window.UNMASK.csp_nonce) || '';
    if (nonce) s.setAttribute('nonce', nonce);
    document.head.appendChild(s);
  }

  function submitProviderToken(providerToken){
    ask(API_BASE + '/verify', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      // bt: the page's beacon token, so the daemon can write the score it
      // computes on the beacon that reports the outcome (the answer itself
      // no longer carries the number).
      body:JSON.stringify({ token: captchaToken, provider_token: providerToken, bt: (window.UNMASK && window.UNMASK.beacon_token) || '' })
    }).then(parseJSON)
    .then(function(res){
      if(res.data.ok===1){
        _bcDebug(bvPhaseForCaptchaPass(), { method:'provider' });
        noteSolved();
        passAndRedirect();
      } else {
        _bcDebug('verify_ng', { method:'provider', http_status: res.status, error: res.data.error, detail: res.data.detail });
        providerRetry(t.wrong);
      }
    }).catch(function(e){
      // The same dead end by another road: no answer, or not the daemon's.
      verifyFailed(e, 'provider');
      providerRetry(t.error + ' ' + failCode(e));
    });
  }

  // Post-click status: hide the checkbox / math, show a spinner + message so a
  // slow /verify or a slow redirect target never leaves the visitor unsure
  // whether their click registered.  done=true marks success (= a checkmark
  // kept on screen with the spinner while the destination page loads).
  function showCaptchaBusy(msg, done){
    var cr=document.getElementById('clickRow'); if(cr) cr.style.display='none';
    var mf=document.getElementById('mathFallback'); if(mf) mf.style.display='none';
    var em=document.getElementById('errMsg'); if(em) em.style.display='none';
    var box=document.getElementById('captchaBusy');
    var m=document.getElementById('captchaBusyMsg');
    if(!box||!m) return;
    box.style.display='flex';
    m.textContent=(done?'✓ ':'')+msg;
    m.style.color=done?'#15803d':'#475569'; // both read at 4.5:1 on the card
    // The "connecting to the site" sub-line belongs to the success state only.
    // Hide it during a plain "verifying" pass so a retry never shows a stale line.
    if(!done){ var sb=document.getElementById('captchaBusySub'); if(sb) sb.style.display='none'; }
    // On success the instruction ("please tick the box") and the why-this-check
    // note have done their job -- the box they refer to is gone, so leaving
    // them up reads as a stale prompt.  Success never returns to the checkbox
    // (passAndRedirect navigates away), so there is nothing to restore.
    if(done){
      var dsc=document.getElementById('captchaDesc'); if(dsc) dsc.style.display='none';
      var nt=document.getElementById('captchaNote'); if(nt) nt.style.display='none';
    }
  }

  // staleAnswer: the daemon's refusals that no further answer from this page
  // gets past, so the page starts over with a fresh one.  provider_required
  // is the site having been set to a CAPTCHA provider while this page, drawn
  // before, was open: every answer from it was refused, and the card went on
  // asking for another.
  function staleAnswer(err){
    return err === 'stale_challenge' || err === 'pow_required' || err === 'provider_required';
  }

  function submitClick(){
    document.getElementById('errMsg').style.display='none';
    showCaptchaBusy(t.checking || 'Verifying...');
    var clickAt = Math.round(performance.now());
    ask(API_BASE + '/verify', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({
        token: captchaToken,
        ct: (window.UNMASK && window.UNMASK.ct) || '', // proof-of-load token bound to this client + this challenge
        pow: powProof,                                 // the proof-of-work leg, when the chain ran one
        bt: (window.UNMASK && window.UNMASK.beacon_token) || '', // for the score on the outcome beacon
        sig: {
          mouseTrail: sig.mouseTrail,
          untrusted:  sig.untrusted,
          maxTouchPoints: sig.maxTouchPoints,
          scrolls:    sig.scrolls,
          keys:       sig.keys,
          hasMouseEvents: sig.hasMouseEvents,
          hasTouchEvents: sig.hasTouchEvents,
          windowSize: sig.windowSize,
          screenSize: sig.screenSize,
          clickAt:    clickAt - (sig.loadAt || 0),  // ms elapsed since the captcha was shown
        }
      })
    }).then(parseJSON)
    .then(function(res){
      if(res.data.ok===1){
        _bcDebug(bvPhaseForCaptchaPass(), {});
        noteSolved();
        passAndRedirect();
      } else if (res.data && staleAnswer(res.data.error)) {
        // The page's token has run out, the daemon wants the proof-of-work
        // this page should have solved first, or the site has moved to a
        // CAPTCHA this page does not carry.  Not a score to fall back from,
        // and the fallback's question needs the same token: say so, start over.
        challengeExpired('stale_challenge', { method: 'behavioral', http_status: res.status, error: res.data.error });
      } else if (res.data && res.data.error === 'rate_limit') {
        stuck({ status: res.status }, 'behavioral');
      } else {
        // A low score, or an answer the daemon found too quick after the
        // page was served (too_fast): either way the arithmetic is the way
        // on.  The score itself is the daemon's to record, on this beacon.
        _bcDebug('verify_ng', { http_status: res.status, error: res.data && res.data.error });
        // checkbox couldn't confirm -> switch to the numeric-add fallback (= UX rescue).
        // bots score low here, but LLMs can solve numeric add, so bot bypass risk exists.
        // Still, the 2-stage gate "behavioral failed + numeric add solved" keeps simple scrapers out.
        showMathFallback();
      }
    }).catch(function(e){
      var bz=document.getElementById('captchaBusy'); if(bz) bz.style.display='none';
      var cr=document.getElementById('clickRow'); if(cr) cr.style.display='';
      verifyFailed(e, 'behavioral');
      var cb = document.getElementById('notRobot');
      cb.checked = false;
      cb.disabled = false;
    });
  }

  function passAndRedirect(){
    // Leaving this page is now intentional: suppress the abandonment beacon,
    // which pagehide would otherwise fire on the very navigation that means
    // the visitor succeeded.
    try { window.__unmaskPassed = true; } catch (_) {}
    // Success state stays painted (✓ + spinner) while the destination loads --
    // location.replace doesn't unload this page until the target renders.  The
    // sub-line says the check passed AND the site is now loading, so a slow
    // origin doesn't read as "verified but stuck / not connecting".
    showCaptchaBusy(t.verified || 'Verified', true);
    var sub=document.getElementById('captchaBusySub');
    if(sub){
      // A status line from here on: what it says next (showStayed) is read
      // out too.  Set before the text, so the role is there when it changes.
      sub.setAttribute('role','status');
      sub.textContent=(t.connecting||'Connecting to the site…'); sub.style.display='';
    }
    var u=new URL(location.href);
    // Only when a test parameter is there: URLSearchParams writes the whole
    // query back on any delete, an absent name included (%20 becomes +, /
    // becomes %2F, a bare "flag" gains "="), and the page would then load at
    // a URL the link never had -- one that no longer matches this page, so
    // returnToArrival would not step back either.
    if (u.searchParams.has('_test_bot')) u.searchParams.delete('_test_bot');
    if (u.searchParams.has('_test_ja4')) u.searchParams.delete('_test_ja4');
    // the following paths have no "original page" (= test or direct access), so redirect to "/".
    //   - /unmask/challenge.html / /unmask/challenge/   direct challenge access
    //   - /unmask/(admin/)?test/...                     the WHOLE test subtree:
    //                                                    force-* flavors and the
    //                                                    site-scoped preview
    //                                                    (/test/site/<site>/).
    //                                                    Reloading any of them
    //                                                    just serves another
    //                                                    challenge = a loop.
    // Matching the subtree wholesale (not per-page shapes) is deliberate: the
    // 0.1.13 PoW loop happened because a per-shape copy here drifted from the
    // site-id parser at the top of this file over whether a site segment may
    // contain dots.  /unmask/challenge/ itself is back to exactly one shape,
    // and anything under /test/ is by definition not an original page.
    if (ownPage(u.pathname)) {
      // Test-only override: ?_test_redirect=PATH (same-origin only).  Empty
      // or off-site falls back to "/".
      //
      // Resolving against location.origin and comparing origins is not a
      // stylistic choice over inspecting the first two characters -- it is the
      // only form that holds.  The previous guard required a leading "/" and
      // rejected "//host" and "/\host" by looking at charAt(1), which reads as
      // exhaustive and is not: the URL parser strips TAB, CR and LF from
      // anywhere in the input BEFORE parsing, so "/<TAB>/evil.example" passes a
      // character check on the string as written and is then parsed as
      // "//evil.example" -- a protocol-relative, off-site redirect.  Any such
      // check is a guess about what the parser will do with the string; asking
      // the parser is not.  A "javascript:" URL falls out too (its origin is
      // "null"), as does anything unparseable.
      //
      // The gate around this block is the challenge / test path, not a test
      // flag, so this runs on ordinary installs: a visitor who completes a
      // challenge at /unmask/challenge/?_test_redirect=... goes where it says.
      //
      // What navigates is the resolved URL itself (rt.href), never its path
      // put back together: a same-origin URL can still have a path that
      // begins with "//" -- "/.//evil.example" resolves to the path
      // "//evil.example" -- and a path handed to location.replace on its own
      // is a network-path reference, i.e. a link to another host.
      var target = '/';
      var qsRedir = u.searchParams.get('_test_redirect');
      if (qsRedir) {
        try {
          var rt = new URL(qsRedir, location.origin);
          if (rt.origin === location.origin) target = rt.href;
        } catch (e) { /* unparseable -> "/" */ }
      } else {
        // _return: the page the visitor asked for, from a dispatcher that
        // sent the browser here instead of serving the challenge at the
        // page's own address -- the Apache snippet answers with a redirect.
        // Without it a pass on that setup landed on the site's top page,
        // whatever had been asked for.  Read as _test_redirect is, through
        // the parser and on this origin only; and never one of this page's
        // own addresses, which would be another challenge on every pass.
        //
        // _orig is not it, though it carries the same URL there: the JSON
        // answer to an API call names /unmask/challenge/?_orig=<the API's
        // path> as the page to send the visitor to, and that path is not a
        // page to load.
        var back = u.searchParams.get('_return');
        if (back) {
          try {
            var bt = new URL(back, location.origin);
            if (bt.origin === location.origin && !ownPage(bt.pathname)) target = bt.href;
          } catch (e) { /* unparseable -> "/" */ }
        }
      }
      leave(target);
    } else if (!returnToForm() && !returnToArrival(u.pathname+u.search)) {
      // The absolute URL for the same reason as above: a page asked for as
      // https://site//other.example/x has the path "//other.example/x",
      // which on its own reads as a link to other.example.
      leave(withHash(location.origin+u.pathname+u.search));
    }
  }

  // The address to leave for, with this page's fragment on it -- a section
  // of the page, a single-page app's route -- or the visitor lands at the
  // top of the page, or on the app's first screen; it never reaches the
  // server, so this address is the only place it is.  But an address that
  // differs from this page's only in its fragment is a move within this
  // page, which loads nothing.  So this page's own entry first takes an
  // address that differs in its query as well (a bare "?" or a trailing "&",
  // which no request is made for), and the page then loads as for any other
  // address, fragment and all.  A reload would not do: it puts back where
  // this page was scrolled, the top, in place of the fragment, and it would
  // send a POST again.  Should the entry not take the new address, the page
  // leaves without the fragment, as it always did, rather than stay where it
  // is.
  function withHash(to){
    var hash = location.hash; // gone from here once the entry has moved on
    if (!hash) return to;
    // Where a test parameter was dropped the address differs anyway.
    if (to === location.origin + location.pathname + location.search) {
      try {
        history.replaceState(history.state, '', to + (location.search ? '&' : '?'));
      } catch (_) {
        return to;
      }
    }
    return to + hash;
  }

  // The address behind a pass can be a file.  The browser hands the answer to
  // its downloads and keeps on screen the page that asked for it -- this one,
  // or the relay after a step back -- still saying that the site is loading,
  // for as long as the tab stays open.  Nothing in the browser tells the
  // page: no event fires for a navigation that ends as a download (or as a
  // 204), and the Navigation API's promises for one neither settle nor reject
  // (Chromium 158).
  //
  // nginx can tell it, where the site's configuration lets unmask's header
  // through (dlMark, below): then the page says that the download started,
  // at once.  Without that word the page goes by the clock.  Still here some
  // seconds after it left, it says what a file would have done, and offers
  // the two moves there are: the page before this one, and the same address
  // once more.
  //
  // A page that is only slow is still on its way at that point, and nothing
  // here stops it: the notice says "if", and the page takes this one's place
  // when it arrives.  So after the five seconds an address of any other kind
  // gets, the spinner and the loading line stay, and the notice goes under
  // them; a visitor told that nothing is loading opens the address again,
  // which a slow site answers no sooner.  Asking the server first what the
  // address is (a HEAD, a fetch) would be a second request to the site on
  // every pass, and a download counted twice.
  //
  // fileLike: an address ending in a format that browsers save rather than
  // show.  A hint -- the server decides what an answer is -- but a strong
  // one: after two seconds the spinner stops and the notice takes the loading
  // line's place.  Such an address also keeps off the step back
  // (returnToArrival): after one, the entry behind the relay is the file's,
  // and the Back button fetches the file again instead of leaving.
  var STAY_MS = 5000, STAY_FILE_MS = 2000;
  function fileLike(path){
    return /\.(?:zip|7z|rar|lzh|tar|gz|tgz|bz2|xz|zst|pdf|epub|mobi|docx?|xlsx?|pptx?|csv|exe|msi|dmg|pkg|deb|rpm|apk|iso|jar)$/i.test(path);
  }
  var stayTimer = 0;
  function leave(to){
    // The mark first: the request that follows carries it.
    dlMark(function(){
      if (stayTimer) { clearTimeout(stayTimer); stayTimer = 0; }
      showStayed(to, 'started');
    });
    location.replace(to);
    if (stayTimer) clearTimeout(stayTimer);
    var path = '';
    try { path = new URL(to, location.href).pathname; } catch (_) {}
    var file = fileLike(path);
    stayTimer = setTimeout(function(){ stayTimer = 0; showStayed(to, file ? 'file' : 'slow'); }, file ? STAY_FILE_MS : STAY_MS);
  }
  // A page the back/forward cache keeps is not on screen: no clock runs on
  // it, to change it behind the visitor's back.  And the page it left for
  // has come: nothing is waited for any more.
  window.addEventListener('pagehide', function(){
    if (stayTimer) { clearTimeout(stayTimer); stayTimer = 0; }
    dlStop();
  });

  // The word from nginx that the answer is a download (http.inc, "A pass
  // that ends as a download").  As the page leaves it writes a mark, a cookie
  // of eight characters of its own choosing, and the request it leaves with
  // carries the mark.  An answer that is a file -- sent as an attachment, or
  // of a type no browser shows -- goes out with the same cookie rewritten:
  // "a." or "f." and the eight characters.  The page, still on screen, reads
  // it within a tenth of a second of the answer's headers, while the download
  // runs.
  //
  // The eight characters are what makes the answer this page's own: the
  // cookie jar is one for every tab of the site, and two tabs can pass a
  // challenge in the same second.  The request needs the mark only as it
  // goes out, so the page takes it back after three seconds -- time for a
  // redirect or two on the way to the file -- and keeps listening: a later
  // download in another tab then carries no mark of this page's.  A mark or
  // an answer already in the jar as this page leaves is another tab waiting
  // (alone = false): the two requests can then go out with either mark.
  //
  // Where nginx does not send the word -- a location or a server of the site
  // with an add_header of its own, an answer the proxy in front rewrites --
  // nothing arrives and the clock above decides, as before.
  var DL_MARK_MS = 3000, DL_WATCH_MS = 60000, DL_BACK_MS = 1200;
  var dl = null;
  function dlJar(){
    var m = document.cookie.match(/(?:^|;\s*)_bvd=([^;]*)/);
    return m ? m[1] : '';
  }
  function dlPut(v, age){
    document.cookie = '_bvd=' + v + ';path=/;max-age=' + age + ';SameSite=Lax';
  }
  // Stop listening, and take back what is this page's: its mark, or the
  // answer to it.  Another tab's is left alone.
  function dlStop(){
    if (!dl) return;
    clearInterval(dl.poll); clearTimeout(dl.drop); clearTimeout(dl.back);
    try {
      var v = dlJar();
      if (v === dl.n || v === 'a.' + dl.n || v === 'f.' + dl.n) dlPut('', 0);
    } catch (_) {}
    dl = null;
  }
  function dlMark(onStarted){
    dlStop();
    try {
      var n = '';
      while (n.length < 8) n += Math.random().toString(36).slice(2);
      n = n.slice(0, 8);
      var me = dl = { n: n, alone: !dlJar(), poll: 0, drop: 0, back: 0 };
      dlPut(n, 10);
      me.drop = setTimeout(function(){
        try { if (dl === me && dlJar() === n) dlPut('', 0); } catch (_) {}
      }, DL_MARK_MS);
      var t0 = Date.now();
      me.poll = setInterval(function(){
        if (dl !== me) return;
        var v = '';
        try { v = dlJar(); } catch (_) {}
        if (v === 'a.' + n || v === 'f.' + n) {
          clearInterval(me.poll); clearTimeout(me.drop);
          try { dlPut('', 0); } catch (_) {}
          onStarted();
          // Step back to the page the visitor was on, as the browser leaves
          // them there when a link to a file is followed with no challenge
          // in between.  A moment later, not at once: the line is read, and
          // the browser has taken the answer for its downloads by then -- a
          // step back before it has ends the request, and the download with
          // it.  After that the download runs on whatever the page does.
          if (me.alone && dlMayReturn()) {
            me.back = setTimeout(function(){
              if (dl !== me) return;
              me.stepped = true; // the step is taken: the back link takes no second one
              history.back();
            }, DL_BACK_MS);
          }
        } else if (Date.now() - t0 > DL_WATCH_MS) {
          dlStop();
        }
      }, 100);
    } catch (_) {
      dlStop();
    }
  }
  // Stepping back by itself only where that is known to leave the download
  // alone, and to leave the visitor where they were:
  //   - a desktop Chromium.  userAgentData is a Chromium's, and there on
  //     https only.  A tablet's says "not mobile" too, so the platform is
  //     asked; and one showing the desktop site names a desktop's platform,
  //     so the pointer is asked as well: a mouse or a trackpad.
  //   - a visit the browser counted to the visitor (UNMASK.by_user, from
  //     the request's Sec-Fetch-User).  A page that sends its visitor on by
  //     itself -- "your download starts in a moment" -- would do so again
  //     when the step back loads it once more, and fetch the file a second
  //     time.  A refresh in its markup is told apart that way, and a script
  //     that waited longer than a few seconds; a quicker script is not.
  //   - at the top level, with an entry before this one.
  // Anything else gets the line and the link, and the visitor takes the
  // step.
  function dlMayReturn(){
    try {
      var ua = navigator.userAgentData;
      return !!ua && ua.mobile === false && /^(?:Windows|macOS|Linux|Chrome OS|Chromium OS)$/.test(ua.platform || '') &&
             window.matchMedia('(hover: hover) and (pointer: fine)').matches &&
             !!window.UNMASK && window.UNMASK.by_user === 1 &&
             window.top === window && history.length > 1;
    } catch (_) {
      return false;
    }
  }
  // The step back was taken by the page itself, and is on its way.
  function dlStepped(){
    return !!(dl && dl.stepped);
  }
  // The line that says the site is loading: under "Verified" on the card,
  // or the page's own line when no card is up.
  function stayLine(){
    var sub = document.getElementById('captchaBusySub');
    return (sub && sub.getClientRects().length) ? sub : document.getElementById('msg');
  }
  // how: 'slow' -- still here after the wait, and the address may be a page
  // on its way: the notice goes under the loading line; 'file' -- the address
  // is a file's by its name, so nothing is taken to be loading any more;
  // 'started' -- nginx said the answer is a download.  The last can come
  // after one of the first two, and takes its place.  'form' -- the page
  // answered a form and has not left (returnToForm): the line says that the
  // form did not go out, and the way back to it is the one link.
  var stayUndo = null;
  function showStayed(to, how){
    revealNow(); // a line nobody can see says nothing
    if (stayUndo) stayUndo();
    var line = stayLine();
    if (!line || !line.parentNode) return;
    // An operator's older copy of the page, whose card has no busy lines:
    // the line above the card, which the card had put away.
    if (!line.getClientRects().length) line.style.display = 'block';
    var was = line.textContent, off = [], added = [];
    var notice = how === 'form' ? (t.unsent || L.en.unsent)
               : how === 'started' ? (t.started || 'Your download has started.')
                                   : (t.stayed || 'If this was a file, your download has started.');
    if (how !== 'slow') {
      // Hidden, not removed: the lines stay where they are.
      var stop = document.querySelectorAll('.spinner, #powProgress');
      for (var i = 0; i < stop.length; i++) {
        if (stop[i].style.visibility === 'hidden') continue;
        stop[i].style.visibility = 'hidden';
        off.push(stop[i]);
      }
      line.textContent = notice;
    } else {
      // Under the loading line and in its type; inline, so a theme that ends
      // the line with a mark of its own (the terminal's cursor) still does.
      var br = document.createElement('br'), note = document.createElement('span');
      note.id = 'stayNote';
      note.textContent = notice;
      line.appendChild(br);
      line.appendChild(note);
      added.push(br, note);
    }
    var row = document.createElement('div');
    row.id = 'stayRow';
    row.style.cssText = 'display:flex;flex-wrap:wrap;justify-content:center;gap:.3em 1.5em;margin:.8em 0 0;font-size:.9em';
    var link = function(id, text, href, go){
      var a = document.createElement('a');
      a.id = id; a.href = href; a.textContent = text;
      a.style.cssText = 'color:inherit;text-decoration:underline;padding:.35em 0';
      a.addEventListener('click', function(e){ e.preventDefault(); go(); });
      row.appendChild(a);
    };
    // Only with a page to go back to: a link that opened a tab of its own
    // has nothing before this page.  And not in a frame, where a step back
    // can be the page around it leaving.
    if (window.top === window && history.length > 1) {
      // Not a second step when the page has just taken one: the browser
      // counts from the entry it is already going to.  Neither link does
      // anything then: the page is on its way out.
      link('stayBack', t.stayBack || 'Back to the previous page', '#', function(){
        if (dlStepped()) return;
        dlStop();
        if (how === 'form') {
          // Still here long after: there was no entry behind this one, and
          // the step led nowhere.
          if (stayTimer) clearTimeout(stayTimer);
          stayTimer = setTimeout(function(){ stayTimer = 0; leave(to); }, 2 * STAY_MS);
        }
        history.back();
      });
    }
    // The page as it was before the notice: the loading look again.
    stayUndo = function(){
      stayUndo = null;
      if (how !== 'slow') line.textContent = was;
      for (var j = 0; j < off.length; j++) off[j].style.visibility = '';
      for (var k = 0; k < added.length; k++) if (added[k].parentNode) added[k].parentNode.removeChild(added[k]);
      if (row.parentNode) row.parentNode.removeChild(row);
    };
    // The same address once more: the loading look again, and the same wait.
    if (how !== 'form') link('stayAgain', t.stayAgain || 'Open it again', to, function(){
      if (dlStepped()) return;
      if (stayUndo) stayUndo();
      leave(to);
    });
    line.parentNode.insertBefore(row, line.nextSibling);
  }
  // What the relay says and offers when its step back leaves it on screen
  // (back.html): the strings in the visitor's language -- msg by the clock,
  // go when nginx said the answer is a download; whether the visitor
  // started the visit themselves (by: see dlMayReturn); the type of this
  // page's line (st), for a pass that showed nothing to take it from; and
  // the type the two links have here (rt), which is that of the line's
  // parent.
  function stayNow(){
    var pick = function(el){
      var o = {};
      try {
        var cs = getComputedStyle(el);
        ['color', 'fontSize', 'lineHeight', 'fontWeight', 'fontStyle', 'fontFamily', 'letterSpacing'].forEach(function(n){
          if (typeof cs[n] === 'string' && cs[n]) o[n] = cs[n];
        });
      } catch (_) {}
      return o;
    };
    var line = stayLine();
    return { msg: t.stayed, go: t.started, back: t.stayBack, again: t.stayAgain,
             by: (window.UNMASK && window.UNMASK.by_user === 1) ? 1 : 0,
             st: pick(document.getElementById('msg')), rt: pick(line && line.parentNode) };
  }

  // Leave a passed challenge by stepping BACK to the history entry the visitor
  // arrived on, so the page they asked for keeps where they came from.
  //
  // location.replace makes this page the referrer of the page it loads: the
  // site's analytics read a referral from the site itself and count a search
  // or a link from another site as a direct visit, and the site's own log
  // loses the source too.  No page can hand another site's referrer to a
  // navigation, but a history entry keeps the one it was fetched with, and the
  // browser fetches an entry whose page is gone again with it.  So: push a copy
  // of this entry (pushState shares its record, stored referrer included),
  // replace the copy with the relay page, and the relay steps back -- to the
  // arrival entry, now fetched with the pass cookie and the visitor's original
  // Referer, and document.referrer to match.
  //
  // The cost: one extra short request, and the page lands as a back/forward
  // navigation.  Chromium also counts a page that adds history without a click
  // as one that may trap the Back button, so until the visitor clicks, taps
  // or types on the landing page, its entry is skipped when they press Back
  // from a LATER page reached without a click (address bar, bookmark).  Back
  // from the landing page itself works as before.
  //
  // The relay is a page of its own, on screen until the site answers.  Blank,
  // it took away the "loading" this page shows for that whole wait -- seconds
  // on a slow site -- so it paints what this page was showing (lookNow).
  //
  // Only where it keeps something and is safe; anything else leaves the old
  // way (returns false):
  //   - the referrer is another site's: an own-site or empty referrer is not
  //     a source to keep, and a visitor moving within the site keeps the
  //     plain path;
  //   - UNMASK.step_back: the server saw a GET of a page it knows (going back
  //     to a POST entry asks to resend the form; forward-auth never sets it);
  //   - the page itself is unchanged by the test parameters dropped above,
  //     which the re-fetched entry would still carry;
  //   - the address does not end as a file's does (fileLike): there is no
  //     page to keep a source for, and a file leaves the relay on screen with
  //     the file's own entry behind it;
  //   - a fresh navigation ("navigate"), at the top level, not prerendering:
  //     a reloaded or revisited entry may have entries after it, and a
  //     prerendered page has a single one, so the push could not be checked;
  //   - pushState, sessionStorage, and room under the 50-entry history cap;
  //   - no step back for this URL in the last minute.  A challenge that comes
  //     back after a step back (a cached copy, a pass the server did not take)
  //     is already stopped twice: it loaded as "back_forward", and the relay
  //     is still ahead of it in history, so a push adds no entry.  The mark
  //     is the last stop, for a browser that gets both of those wrong.
  // ownPage: a path that is this page's own (the challenge, the test
  // subtree) and not a page of the site -- there is no "original page" behind
  // it, and loading it again serves another challenge.
  function ownPage(path){
    return path === '/unmask/challenge.html' ||
           /^\/unmask\/challenge\/?$/.test(path) ||
           /^\/unmask\/(admin\/)?test(\/|$)/.test(path);
  }

  // passIsOnHttps: whether the https side of this site holds a pass this page
  // is barred from replacing.  Asked by its name: a cookie called _bv that
  // cannot be set, by a page that has just set another one.  An address is
  // sent there once in ten minutes, and five of them in half a minute, as a
  // site that sends https back to http would have the browser go round for good.
  // Not on another port than http's own, whose https counterpart nothing
  // names; not on a page that answers a form, which goes back to the form
  // (returnToForm); and not where the request had a _bv the script does not
  // see (bv_sent: a proxy in front makes every cookie HttpOnly).  A pass of
  // the https side is not sent here, so that one is this side's own, and
  // there need be no https side at all.
  function passIsOnHttps(){
    if(location.protocol!=='http:'||location.port||ownPage(location.pathname)) return false;
    if(window.UNMASK&&(window.UNMASK.form_back===1||window.UNMASK.bv_sent===1)) return false;
    var KEY='unmask_https',here=location.host+location.pathname+location.search,now=Date.now(),sent=[];
    try {
      if(/(?:^|;\s*)_bv=/.test(document.cookie)) return false;
      document.cookie='_bv=0;path=/;SameSite=Lax';
      if(/(?:^|;\s*)_bv=/.test(document.cookie)){
        document.cookie='_bv=;path=/;expires=Thu, 01 Jan 1970 00:00:00 GMT;SameSite=Lax';
        return false;
      }
      try { sent=JSON.parse(sessionStorage.getItem(KEY)).filter(function(s){ return now-s[1]<600000; }); } catch(_) {}
      if(sent.some(function(s){ return s[0]===here; })||sent.filter(function(s){ return now-s[1]<30000; }).length>=5) return false;
      sessionStorage.setItem(KEY,JSON.stringify(sent.concat([[here,now]])));
      return true;
    } catch(_) { return false; }
  }

  // solvedBefore: how many challenges this tab has solved for this address, one
  // after the other, the next one there in place of the page each time.  One is
  // one too many: the pass it earned did not get the visitor in.  Such a load
  // began the moment the last solve sent the visitor on; one that began later
  // came after the page was shown (it refreshes itself every half a minute, or
  // the visitor was back), and starts a new row.  Kept in the tab, where
  // nothing on the way can take it off.  Not for the pages that are a challenge
  // each time they are opened (ownPage).
  var SOLVED='unmask_solved', HERE=location.href.split('#')[0], solvedBefore=0;
  try {
    var _last=JSON.parse(sessionStorage.getItem(SOLVED));
    if(_last&&_last.to===HERE&&Math.abs(Date.now()-performance.now()-_last.t)<2000&&!ownPage(location.pathname)) solvedBefore=_last.n|0;
  } catch(_) {}
  function noteSolved(){
    try { sessionStorage.setItem(SOLVED,JSON.stringify({ to:HERE, n:solvedBefore+1, t:Date.now() })); } catch(_) {}
  }
  function forgetSolved(){
    try { sessionStorage.removeItem(SOLVED); } catch(_) {}
  }

  function returnToArrival(to){
    try {
      if (!window.UNMASK || window.UNMASK.step_back !== 1) return false;
      if (to !== location.pathname + location.search) return false;
      if (fileLike(location.pathname)) return false;
      if (window.top !== window || document.prerendering) return false;
      var ref = document.referrer;
      if (!ref || new URL(ref).origin === location.origin) return false;
      var nav = performance.getEntriesByType && performance.getEntriesByType('navigation')[0];
      if (!nav || nav.type !== 'navigate') return false;
      if (!history.pushState || history.length >= 50) return false;
      var KEY = 'unmask_back';
      var last = null;
      try { last = JSON.parse(sessionStorage.getItem(KEY) || 'null'); } catch (_) {}
      if (last && last.to === to && Date.now() - last.t < 60000) {
        sessionStorage.removeItem(KEY);
        return false;
      }
      // Kept after the step back on purpose: it is what tells a challenge
      // that comes back within the minute not to step back again.  The
      // fragment is the entry's own on a step back; the relay needs it where
      // it cannot step back and loads the address itself.
      sessionStorage.setItem(KEY, JSON.stringify({ to: to, hash: location.hash, t: Date.now(), look: lookNow(), stay: stayNow() }));
      var before = history.length;
      history.pushState(history.state, '', location.href);
      if (history.length !== before + 1) {
        // No new entry: nothing to step back past.  The caller's replace
        // takes the same URL, so a copy that did land is overwritten.
        sessionStorage.removeItem(KEY);
        return false;
      }
      // Back here from the back/forward cache instead of re-fetched (a
      // browser that keeps a no-store page whose cookies changed): go on to
      // the page as before.
      window.addEventListener('pageshow', function(e){
        if (e.persisted) leave(withHash(location.origin + to));
      });
      location.replace('/unmask/static/back.html');
      return true;
    } catch (_) {
      return false;
    }
  }

  // Leave a passed challenge that answered a form.  The site never saw the
  // form, and opening the address this page is at would not send it: that is
  // where the form was sent to, and a GET of it is seldom a page at all.  What
  // the visitor typed is one entry back, on the page the form is on.
  //
  // The step is the visitor's (showStayed 'form'), and the page says why: that
  // page comes back as it was left, so it looks like one whose form did go
  // out.  Many also turn their button off as the form is sent, against a
  // second click, and a page kept by the back/forward cache returns with the
  // button still off; the line says what to do about it, as nothing can be
  // said there.
  //
  // UNMASK.form_back: the server saw the form come from a page of this host;
  // UNMASK.form_page: that page's address, "" where there is none to open.
  //
  // Some visitors have nothing to go back to, or nobody to send the form
  // again, and the page moves on by itself:
  //   - no entry before this one: the form opened a tab of its own.  A browser
  //     with the Navigation API says whether there is one of this site; the
  //     others say only how many entries there are;
  //   - in a frame, where a step back can be the page around it leaving.  Both
  //     get the form's page;
  //   - a page that sent its form by itself, a "please wait" on it, does not
  //     send it again when it is put back as it was left: it is loaded anew.
  //     Told apart where the browser says which forms the visitor sent
  //     (UNMASK.by_user): a Chromium does, on https, and userAgentData is
  //     there only then.  Safari never says it, so there every form is taken
  //     to be the visitor's.
  // Once a minute for one address: such a page would go round and round with
  // a pass the server does not take.  After that, and without an address to
  // open, the old way (false).
  function returnToForm(){
    try {
      var U = window.UNMASK;
      if (!U || U.form_back !== 1) return false;
      var to = location.pathname + location.search, page = U.form_page ? location.origin + U.form_page : '';
      var nav = window.navigation, form = null;
      if (window.top === window && (nav && typeof nav.canGoBack === 'boolean' ? nav.canGoBack : history.length > 1)) {
        if (!navigator.userAgentData || U.by_user === 1) {
          showStayed(page || location.origin + to, 'form');
          return true;
        }
        // The entry itself, before what the Referer said of it: a site can
        // have its pages send less than their address.
        form = nav && nav.entries && nav.currentEntry ? nav.entries()[nav.currentEntry.index - 1] : null;
        if (form && form.url) page = form.url.replace(/#.*$/, '');
      }
      var KEY = 'unmask_form', last = null;
      try { last = JSON.parse(sessionStorage.getItem(KEY) || 'null'); } catch (_) {}
      if (last && last.to === to && Date.now() - last.t < 60000) {
        sessionStorage.removeItem(KEY);
        return false;
      }
      if (!page) return false;
      sessionStorage.setItem(KEY, JSON.stringify({ to: to, t: Date.now() }));
      leave(page);
      return true;
    } catch (_) {
      return false;
    }
  }

  // What the visitor is looking at as this page leaves, for the relay to
  // paint in the same places (back.html): the background, and the CAPTCHA
  // card, spinner, logo, progress bar and lines of text that are on screen,
  // each with its box and its computed style.  Computed, so the theme and the
  // operator's colours and branding come along without the relay knowing any
  // of them; on screen only, so an invisible-style pass hands over the bare
  // background it showed.  null on any failure: the relay then stays blank,
  // as before.
  function lookNow(){
    try {
      var shown = function(el){
        if (!el || !el.getClientRects().length) return false;
        for (var e = el; e && e.nodeType === 1; e = e.parentElement) {
          var cs = getComputedStyle(e);
          if (cs.visibility === 'hidden' || parseFloat(cs.opacity) === 0) return false;
        }
        return true;
      };
      // Whole pixels that cover the element: a width rounded down by a
      // fraction of a pixel wraps a line that fit.
      var box = function(el){
        var r = el.getBoundingClientRect(), x = Math.floor(r.left), y = Math.floor(r.top);
        return { x: x, y: y, w: Math.ceil(r.right) - x, h: Math.ceil(r.bottom) - y };
      };
      var parts = [];
      // The CAPTCHA's card first: the spinner and the lines sit on it.
      var card = document.getElementById('captcha');
      if (shown(card)) {
        var cc = getComputedStyle(card), k = box(card);
        k.k = 'box'; k.c = cc.backgroundColor; k.br = cc.borderRadius; k.sh = cc.boxShadow;
        k.bw = cc.borderTopWidth; k.bs = cc.borderTopStyle; k.bc = cc.borderTopColor;
        // The room the card keeps at its sides: the width a line on it has.
        k.pl = (parseFloat(cc.paddingLeft) || 0) + (parseFloat(cc.borderLeftWidth) || 0);
        k.pr = (parseFloat(cc.paddingRight) || 0) + (parseFloat(cc.borderRightWidth) || 0);
        parts.push(k);
      }
      // The spinner is mid-turn: its client rect is the turned square's
      // bounding box, so take the layout size around the same centre, and the
      // angle it has reached, for the relay to turn on from.
      var sp = document.querySelectorAll('.spinner');
      for (var i = 0; i < sp.length; i++) {
        var ss = getComputedStyle(sp[i]);
        if (!shown(sp[i]) || !(parseFloat(ss.borderTopWidth) > 0)) continue;
        var sr = sp[i].getBoundingClientRect(), sw = sp[i].offsetWidth, sh = sp[i].offsetHeight;
        var m = /^matrix\(([-\d.e]+),\s*([-\d.e]+)/.exec(ss.transform || '');
        parts.push({ k: 'spin', x: Math.round(sr.left + sr.width / 2 - sw / 2), y: Math.round(sr.top + sr.height / 2 - sh / 2),
                     w: sw, h: sh, c: ss.borderTopColor, r: ss.borderRightColor, bw: ss.borderTopWidth,
                     a: m ? Math.round(Math.atan2(+m[2], +m[1]) * 180 / Math.PI) : 0 });
        break;
      }
      var logo = document.getElementById('brand-logo');
      if (shown(logo) && /^https?:/i.test(logo.currentSrc || logo.src)) {
        var g = box(logo);
        g.k = 'img'; g.src = logo.currentSrc || logo.src;
        parts.push(g);
      }
      var bar = document.getElementById('powProgress'), fill = document.getElementById('powProgressFill');
      if (shown(bar) && fill) {
        var bs = getComputedStyle(bar), fs = getComputedStyle(fill), a = box(bar);
        // The fill's own width, which a pass has just set to 100%: its box is
        // still on the way there.
        a.k = 'bar'; a.c = bs.backgroundColor; a.br = bs.borderRadius;
        a.fc = fs.backgroundColor; a.fp = parseFloat(fill.style.width) || 0;
        parts.push(a);
      }
      // The type, which way it runs, and how it breaks: Japanese and Korean
      // lines break only at phrases (word-break: keep-all), and the same width
      // wraps elsewhere without it.  back.html applies the same list and
      // nothing else.
      var TEXT = ['color', 'fontSize', 'lineHeight', 'fontWeight', 'fontStyle', 'fontFamily',
                  'letterSpacing', 'textAlign', 'textTransform', 'whiteSpace', 'wordBreak',
                  'overflowWrap', 'lineBreak', 'textWrap', 'direction'];
      // s: the line that says the site is loading, which the relay rewrites
      // when it is left on screen (showStayed picks the same one here).
      var line = null;
      ['#captchaTitle', '#captchaDesc', '#captchaNote', '#msg', '#captchaBusyMsg', '#captchaBusySub',
       '#brand-foot', '.unmask-ref'].forEach(function(sel){
        var el = document.querySelector(sel);
        if (!shown(el) || !el.textContent) return;
        var cs = getComputedStyle(el), q = box(el);
        q.k = 'text'; q.t = el.textContent; q.st = {};
        TEXT.forEach(function(n){ if (typeof cs[n] === 'string' && cs[n]) q.st[n] = cs[n]; });
        if (sel === '#msg' || sel === '#captchaBusySub') line = q;
        parts.push(q);
      });
      if (line) line.s = 1;
      var b = getComputedStyle(document.body);
      return { bg: b.backgroundColor, bgi: b.backgroundImage, title: document.title,
               lang: document.documentElement.lang, dir: document.documentElement.dir, parts: parts };
    } catch (_) {
      return null;
    }
  }

  // numeric-add fallback. Rescues users whose checkbox behavioral check failed.
  function showMathFallback(){
    document.getElementById('clickRow').style.display='none';
    var bz=document.getElementById('captchaBusy'); if(bz) bz.style.display='none';
    document.getElementById('errMsg').style.display='none';
    document.getElementById('mathFallback').style.display='block';
    document.getElementById('captchaDesc').textContent = (t.solveMath || 'Please solve this to continue.');
    // No answer goes out until a question is on the card: fetchMath turns the
    // button on when one has come.  It used to be live from the start, and a
    // number typed under a question that never arrived (the address's budget
    // was spent, the request failed) was posted with no page token -- a call
    // the daemon counts as no page's.
    document.getElementById('submitBtn').disabled = true;
    fetchMath(true);
    document.getElementById('submitBtn').onclick = submitMath;
    // Liveness evidence for the typed answer.  A person entering a number
    // produces input events on any input method -- physical keyboard, IME,
    // on-screen keyboard, speech, paste.  A script that computes the sum and
    // assigns .value produces none, which is the one thing the arithmetic
    // itself cannot tell us (machines are better at addition than people).
    mathShownAt = Date.now();
    mathInputEvents = 0;
    var ai = document.getElementById('answerInput');
    ai.addEventListener('input', function(){ mathInputEvents++; });
    ai.addEventListener('keydown', function(e){
      if(e.key==='Enter') submitMath();
    });
  }
  var mathShownAt = 0, mathInputEvents = 0;

  // asciiDigits: the digits an input method writes -- full-width (as a
  // Japanese, Chinese or Korean one does while it is on), Arabic-Indic,
  // Persian, Devanagari, Thai: the scripts of the languages this page
  // speaks -- as the ones \d and parseInt know.  Such an answer was refused
  // as "not a number", with the sum right.  Written with ranges and a loop:
  // \p{Nd} is a syntax error to the browsers this page still has to run in.
  var DIGIT_ZEROS = [0xFF10, 0x0660, 0x06F0, 0x0966, 0x0E50];
  function asciiDigits(s){
    var out = '';
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i), d = -1;
      for (var k = 0; k < DIGIT_ZEROS.length; k++) {
        if (c >= DIGIT_ZEROS[k] && c <= DIGIT_ZEROS[k] + 9) { d = c - DIGIT_ZEROS[k]; break; }
      }
      out += d < 0 ? s.charAt(i) : String(d);
    }
    return out;
  }

  function submitMath(){
    // The button is off while there is no question to answer (the first is
    // on its way, or could not be drawn) and while an answer is on its way.
    // The Enter key goes by it as well.
    if (document.getElementById('submitBtn').disabled) return;
    var ans = asciiDigits(document.getElementById('answerInput').value.trim());
    if(!ans || !/^\d+$/.test(ans)) {
      showError(t.enterNum || 'Please enter a number.');
      return;
    }
    document.getElementById('submitBtn').disabled = true;
    ask(API_BASE + '/verify',{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      // bt: the page's beacon token, as the other two verifies send it: what
      // the daemon knows of a verify first-hand (here, that it refused the
      // answer) it writes on the beacon that reports the outcome.
      body:JSON.stringify({answer:parseInt(ans), token:captchaToken, ct:captchaCt, pow:powProof,
                           iv:mathInputEvents, dt:(mathShownAt ? Date.now()-mathShownAt : 0),
                           bt:(window.UNMASK && window.UNMASK.beacon_token) || ''})
    }).then(parseJSON)
    .then(function(res){
      if(res.data.ok===1){
        _bcDebug(bvPhaseForCaptchaPass(), { method:'math', iv:mathInputEvents,
                                           downgraded: res.data.downgraded ? 1 : 0 });
        noteSolved();
        passAndRedirect();
      } else if (res.data && staleAnswer(res.data.error)) {
        challengeExpired('stale_challenge', { method: 'math', http_status: res.status, error: res.data.error });
      } else if (res.data && res.data.error === 'rate_limit') {
        stuck({ status: res.status }, 'math');
      } else {
        _bcDebug('verify_ng', { method:'math', http_status: res.status, error: res.data && res.data.error });
        showError(t.wrong);
        // retry with a different question
        fetchMath(false);
      }
    }).catch(function(e){
      verifyFailed(e, 'math');
      document.getElementById('submitBtn').disabled=false;
    });
  }

  // One fetch chain for the JSON endpoints: resolve to {status, data}, and when
  // the body is not JSON reject with the status, so the failure handler can
  // tell a block page or a dead daemon (a status) from a request that never
  // completed (none).
  function parseJSON(r){
    return r.json().then(function(d){ return { status:r.status, data:d }; },
                         function(){ throw { status:r.status }; });
  }
  // Code appended to the generic failure text, so a screenshot says what went
  // wrong: the answer came back but not as JSON (E-<status>: a block page, a
  // proxy, a daemon that is down), the request never completed (E-NET: an
  // extension, a filter, the network), or this page's own code threw (E-JS).
  function failCode(e){
    if (e && typeof e.status === 'number') return '(E-' + e.status + ')';
    if (e && e.name === 'TypeError') return '(E-NET)';
    return '(E-JS)';
  }
  function failKind(e){
    if (e && typeof e.status === 'number') return 'verify_bad_response';
    if (e && e.name === 'TypeError') return 'verify_network';
    return 'verify_exception';
  }
  // The failure handler the verify paths share: show the text with its code
  // and record it, so the hunt page sees what the visitor saw.  (A transport
  // failure used to show the text and leave no trace at all.)
  function verifyFailed(e, method){
    showError(t.error + ' ' + failCode(e));
    failBeacon(e, method);
  }
  // A failure that leaves nothing on the card to press: no question came, or
  // the address has had its fill of checks for now -- an office, a carrier's
  // exit, where other people's count as well -- and the daemon says nothing
  // of this answer.  The text asks to try again in a while; with the field
  // empty and its button off, or the arithmetic refused like the box before
  // it, there was no way to but the browser's own reload.
  function stuck(e, method){
    offerReload(t.error + ' ' + failCode(e), ['clickRow', 'mathFallback', 'captchaDesc', 'captchaNote']);
    failBeacon(e, method);
  }
  function failBeacon(e, method){
    _bcDebug('error', { kind: failKind(e), method: method,
                        http_status: (e && typeof e.status === 'number') ? e.status : 0,
                        error: (e && e.message) ? _bcClip(e.message, 300) : '' });
  }
  // A fresh question (and the proof-of-load token that goes with it).  Shared
  // by the first fall-back and by every retry after a wrong answer.
  function fetchMath(focus){
    // The page's own proof-of-load token goes along: the daemon hands a
    // question only to a client that loaded a challenge page, and hands the
    // same token back as the one the answer will consume.
    var pageCt = (window.UNMASK && window.UNMASK.ct) || '';
    ask(API_BASE + '/captcha/new?ct=' + encodeURIComponent(pageCt)).then(parseJSON).then(function(res){
      var data = res.data || {};
      if (data.error === 'stale_challenge') {
        challengeExpired('stale_challenge', { method: 'captcha_new', http_status: res.status });
        return;
      }
      // A refusal (the address's question budget) or an answer of another
      // shape is reported with its status, the way a non-JSON answer is.  It
      // used to be drawn as the question: "undefined + undefined = ?", which
      // no answer could satisfy.
      if (data.ok === 0 || typeof data.a !== 'number' || typeof data.b !== 'number' || !data.token) {
        throw { status: res.status };
      }
      captchaToken = data.token;
      captchaCt = data.ct || '';
      document.getElementById('mathQ').textContent = data.a + ' + ' + data.b + ' = ?';
      document.getElementById('answerInput').value='';
      if (focus) document.getElementById('answerInput').focus();
      document.getElementById('submitBtn').disabled=false;
    }).catch(function(e){ stuck(e, 'captcha_new'); });
  }

  function showError(msg){
    revealNow(); // an error the visitor cannot see is a silent hang
    var el=document.getElementById('errMsg');
    el.textContent=msg;
    el.style.display='block';
  }

  // The page's ct (proof-of-load token) is good for ct_valid_secs after the
  // page was served -- fifteen minutes by default -- and the checkbox and the
  // arithmetic both hand it to the daemon.  A visitor who came back to the
  // card later than that used to be refused twice in a row: the checkbox as
  // a stale challenge, which the page read as a low score and answered with
  // the arithmetic fallback, whose question the daemon refused for the same
  // reason -- so the page drew "undefined + undefined = ?" and took no
  // answer.  Now the card says the check has expired and offers the one move
  // that works, a reload, which serves a fresh challenge with a fresh token.
  //
  // how: 'stale_challenge' when the daemon said so to something the visitor
  // just did -- the page then reloads on its own after a beat, once; a second
  // refusal in a row within five minutes leaves the button, so a clock or a
  // secret that disagrees cannot spin the page.  'challenge_expired' when the
  // page's own clock ran out first: no reload until the visitor asks, since a
  // tab nobody is looking at should not solve proofs of work for nobody.
  // Either way the box and the field stop taking input: anything they sent
  // would be refused.
  var expiredShown = false;
  function challengeExpired(how, extra){
    if (expiredShown) return;
    expiredShown = true;
    revealNow();
    if (ctTimer) { clearTimeout(ctTimer); ctTimer = 0; }
    var hide = ['clickRow', 'mathFallback', 'captchaBusy', 'errMsg', 'captchaDesc'];
    for (var i = 0; i < hide.length; i++) {
      var h = document.getElementById(hide[i]);
      if (h) h.style.display = 'none';
    }
    var cb = document.getElementById('notRobot'); if (cb) cb.disabled = true;
    var sb = document.getElementById('submitBtn'); if (sb) sb.disabled = true;
    var reload = function(){
      try { window.__unmaskReloading = true; } catch (_) {}
      location.reload();
    };
    var text = t.expired || 'This check has expired. Please reload the page to continue.';
    var box = document.getElementById('ctExpired');
    var msg = document.getElementById('ctExpiredMsg');
    var btn = document.getElementById('ctExpiredReload');
    if (box && msg && btn) {
      msg.textContent = text;
      btn.textContent = t.reload || 'Reload';
      btn.onclick = reload;
      box.style.display = 'block';
    } else {
      // An operator's overlay copy of challenge.html from before this block
      // existed: the error line carries the text, and the visitor reloads
      // by hand.
      showError(text);
    }
    var payload = { kind: how, chmode: chMode, age_ms: Date.now() - start };
    if (extra) for (var k in extra) payload[k] = extra[k];
    _bcDebug('error', payload);
    if (how !== 'stale_challenge') return;
    var KEY = 'unmask_ct_reload';
    try {
      var last = JSON.parse(sessionStorage.getItem(KEY) || 'null');
      if (last && last.to === location.href && Date.now() - last.t < 300000) return;
      sessionStorage.setItem(KEY, JSON.stringify({ to: location.href, t: Date.now() }));
    } catch (_) { return; }
    setTimeout(reload, 1200);
  }

  // The clock on the page's token, started when the card appears (the
  // builtin paths alone use it: a provider's widget has its own).  Time on
  // this page, counted from its start, stands in for the daemon's clock, with
  // a margin so the page gives up a little before the daemon would.  A tab in
  // the background may hold the timer past its time, so the same check runs
  // when the tab comes back.
  var ctTimer = 0;
  function ctDeadline(){
    var secs = (window.UNMASK && window.UNMASK.ct_valid_secs) | 0;
    if (secs <= 0) secs = 900;
    return start + secs * 1000 - 15000;
  }
  function armCTExpiry(){
    if (!(window.UNMASK && window.UNMASK.ct)) return;
    var check = function(){
      // A page that has passed has no more use for the token: left on screen
      // by a download (showStayed), it does not turn into "expired" a
      // quarter of an hour later, with a button that fetches the file again.
      if (window.__unmaskPassed) return;
      if (!expiredShown && Date.now() >= ctDeadline()) challengeExpired('challenge_expired');
    };
    var left = ctDeadline() - Date.now();
    ctTimer = setTimeout(check, left > 0 ? left : 0);
    document.addEventListener('visibilitychange', function(){
      if (document.visibilityState === 'visible') check();
    });
  }

  // Error screen for environments where cookies are disabled or unwritable.
  // Both the PoW path and the flags>=3 path will reload forever without cookies,
  // so display an explicit error before falling into the loop.
  // Cookie-required screen.  Old wording said "to verify your browser",
  // which fed the same "is my browser infected?" anxiety that drove the
  // visitor-copy rewrite above.  Reframe as "needed to load this site" so
  // the visitor understands cookies are a normal site requirement, not a
  // security investigation.
  //
  // A page shown inside another site's page (an iframe) lands here as well: a
  // browser keeps no cookie for it, whatever its settings say.  The frame*
  // texts say to open the page directly, and `open` is the link that does.
  var COOKIE_ERR_I18N = {
    en: { title:'Please enable cookies', desc:'This site needs cookies to load. Please enable cookies in your browser settings and reload this page.', hint:'If you opened this page from inside an app, that app\u2019s built-in browser may be blocking cookies. Open the address below in your usual browser.', copy:'Copy address', copied:'Copied', frameTitle:'Please open this page directly', frameDesc:'This page is shown inside another site, and it cannot load there. Open it in a tab of its own.', open:'Open in a new tab' },
    ja: { title:'Cookie \u3092\u6709\u52b9\u306b\u3057\u3066\u304f\u3060\u3055\u3044', desc:'\u3053\u306e\u30b5\u30a4\u30c8\u3092\u8868\u793a\u3059\u308b\u306b\u306f cookie \u304c\u5fc5\u8981\u3067\u3059\u3002\u30d6\u30e9\u30a6\u30b6\u306e\u8a2d\u5b9a\u3067 cookie \u3092\u6709\u52b9\u306b\u3057\u3066\u3001\u30da\u30fc\u30b8\u3092\u200b\u518d\u8aad\u307f\u8fbc\u307f\u3057\u3066\u304f\u3060\u3055\u3044\u3002', hint:'\u30a2\u30d7\u30ea\u306e\u4e2d\u304b\u3089\u200b\u3053\u306e\u30da\u30fc\u30b8\u3092\u200b\u958b\u3044\u305f\u5834\u5408\u3001\u305d\u306e\u30a2\u30d7\u30ea\u5185\u30d6\u30e9\u30a6\u30b6\u304c cookie \u3092\u200b\u30d6\u30ed\u30c3\u30af\u3057\u3066\u3044\u308b\u3053\u3068\u304c\u3042\u308a\u307e\u3059\u3002\u4e0b\u306e\u30a2\u30c9\u30ec\u30b9\u3092\u200b\u666e\u6bb5\u4f7f\u3063\u3066\u3044\u308b\u200b\u30d6\u30e9\u30a6\u30b6\u3067\u200b\u958b\u3044\u3066\u304f\u3060\u3055\u3044\u3002', copy:'\u30a2\u30c9\u30ec\u30b9\u3092\u30b3\u30d4\u30fc', copied:'\u30b3\u30d4\u30fc\u3057\u307e\u3057\u305f', frameTitle:'\u3053\u306e\u30da\u30fc\u30b8\u3092\u76f4\u63a5\u200b\u958b\u3044\u3066\u304f\u3060\u3055\u3044', frameDesc:'\u307b\u304b\u306e\u30b5\u30a4\u30c8\u306e\u4e2d\u306b\u200b\u8868\u793a\u3055\u308c\u3066\u3044\u308b\u305f\u3081\u3001\u3053\u3053\u3067\u306f\u200b\u8aad\u307f\u8fbc\u3081\u307e\u305b\u3093\u3002\u65b0\u3057\u3044\u30bf\u30d6\u3067\u200b\u958b\u3044\u3066\u304f\u3060\u3055\u3044\u3002', open:'\u65b0\u3057\u3044\u30bf\u30d6\u3067\u958b\u304f' },
    zh: { title:'\u8bf7\u542f\u7528 Cookie', desc:'\u672c\u7ad9\u9700\u8981 Cookie \u624d\u80fd\u6b63\u5e38\u52a0\u8f7d\u3002\u8bf7\u5728\u6d4f\u89c8\u5668\u8bbe\u7f6e\u4e2d\u542f\u7528 Cookie \u540e\u91cd\u65b0\u52a0\u8f7d\u9875\u9762\u3002', hint:'\u5982\u679c\u60a8\u662f\u4ece\u67d0\u4e2a\u5e94\u7528\u5185\u6253\u5f00\u672c\u9875\u9762\uff0c\u8be5\u5e94\u7528\u7684\u5185\u7f6e\u6d4f\u89c8\u5668\u53ef\u80fd\u7981\u7528\u4e86 Cookie\u3002\u8bf7\u5728\u60a8\u5e38\u7528\u7684\u6d4f\u89c8\u5668\u4e2d\u6253\u5f00\u4e0b\u9762\u7684\u7f51\u5740\u3002', copy:'\u590d\u5236\u7f51\u5740', copied:'\u5df2\u590d\u5236', frameTitle:'\u8bf7\u76f4\u63a5\u6253\u5f00\u672c\u9875\u9762', frameDesc:'\u672c\u9875\u9762\u5d4c\u5728\u5176\u4ed6\u7f51\u7ad9\u4e2d\uff0c\u65e0\u6cd5\u5728\u8fd9\u91cc\u52a0\u8f7d\u3002\u8bf7\u5728\u65b0\u6807\u7b7e\u9875\u4e2d\u6253\u5f00\u3002', open:'\u5728\u65b0\u6807\u7b7e\u9875\u4e2d\u6253\u5f00' },
    zht:{ title:'\u8acb\u555f\u7528 Cookie', desc:'\u672c\u7ad9\u9700\u8981 Cookie \u624d\u80fd\u6b63\u5e38\u8f09\u5165\u3002\u8acb\u5728\u700f\u89bd\u5668\u8a2d\u5b9a\u4e2d\u555f\u7528 Cookie \u5f8c\u91cd\u65b0\u8f09\u5165\u9801\u9762\u3002', hint:'\u5982\u679c\u60a8\u662f\u5f9e\u67d0\u500b\u61c9\u7528\u7a0b\u5f0f\u5167\u958b\u555f\u672c\u9801\u9762\uff0c\u8a72\u61c9\u7528\u7a0b\u5f0f\u7684\u5167\u5efa\u700f\u89bd\u5668\u53ef\u80fd\u505c\u7528\u4e86 Cookie\u3002\u8acb\u5728\u60a8\u5e38\u7528\u7684\u700f\u89bd\u5668\u4e2d\u958b\u555f\u4e0b\u9762\u7684\u7db2\u5740\u3002', copy:'\u8907\u88fd\u7db2\u5740', copied:'\u5df2\u8907\u88fd', frameTitle:'\u8acb\u76f4\u63a5\u958b\u555f\u672c\u9801\u9762', frameDesc:'\u672c\u9801\u9762\u5d4c\u5728\u5176\u4ed6\u7db2\u7ad9\u4e2d\uff0c\u7121\u6cd5\u5728\u9019\u88e1\u8f09\u5165\u3002\u8acb\u5728\u65b0\u5206\u9801\u4e2d\u958b\u555f\u3002', open:'\u5728\u65b0\u5206\u9801\u4e2d\u958b\u555f' },
    ko: { title:'\ucfe0\ud0a4\ub97c \ud65c\uc131\ud654\ud574 \uc8fc\uc138\uc694', desc:'\uc774 \uc0ac\uc774\ud2b8\ub97c \ud45c\uc2dc\ud558\ub824\uba74 \ucfe0\ud0a4\uac00 \ud544\uc694\ud569\ub2c8\ub2e4. \ube0c\ub77c\uc6b0\uc800 \uc124\uc815\uc5d0\uc11c \ucfe0\ud0a4\ub97c \ud65c\uc131\ud654\ud55c \ud6c4 \ud398\uc774\uc9c0\ub97c \ub2e4\uc2dc \ub85c\ub4dc\ud574 \uc8fc\uc138\uc694.', hint:'\uc571 \uc548\uc5d0\uc11c \uc774 \ud398\uc774\uc9c0\ub97c \uc5f4\uc5c8\ub2e4\uba74 \ud574\ub2f9 \uc571\uc758 \ub0b4\uc7a5 \ube0c\ub77c\uc6b0\uc800\uac00 \ucfe0\ud0a4\ub97c \ucc28\ub2e8\ud558\uace0 \uc788\uc744 \uc218 \uc788\uc2b5\ub2c8\ub2e4. \uc544\ub798 \uc8fc\uc18c\ub97c \ud3c9\uc18c \uc0ac\uc6a9\ud558\ub294 \ube0c\ub77c\uc6b0\uc800\uc5d0\uc11c \uc5f4\uc5b4 \uc8fc\uc138\uc694.', copy:'\uc8fc\uc18c \ubcf5\uc0ac', copied:'\ubcf5\uc0ac\ub428', frameTitle:'\uc774 \ud398\uc774\uc9c0\ub97c \uc9c1\uc811 \uc5f4\uc5b4 \uc8fc\uc138\uc694', frameDesc:'\uc774 \ud398\uc774\uc9c0\ub294 \ub2e4\ub978 \uc0ac\uc774\ud2b8 \uc548\uc5d0 \ud45c\uc2dc\ub418\uc5b4 \uc788\uc5b4 \uc5ec\uae30\uc5d0\uc11c\ub294 \ub85c\ub4dc\ud560 \uc218 \uc5c6\uc2b5\ub2c8\ub2e4. \uc0c8 \ud0ed\uc5d0\uc11c \uc5f4\uc5b4 \uc8fc\uc138\uc694.', open:'\uc0c8 \ud0ed\uc5d0\uc11c \uc5f4\uae30' },
    es: { title:'Habilite las cookies', desc:'Este sitio necesita cookies para cargar. Habilite las cookies en la configuraci\u00f3n de su navegador y recargue la p\u00e1gina.', hint:'Si abri\u00f3 esta p\u00e1gina desde dentro de una aplicaci\u00f3n, el navegador integrado de esa aplicaci\u00f3n puede estar bloqueando las cookies. Abra la direcci\u00f3n de abajo en su navegador habitual.', copy:'Copiar direcci\u00f3n', copied:'Copiado', frameTitle:'Abra esta p\u00e1gina directamente', frameDesc:'Esta p\u00e1gina se muestra dentro de otro sitio y no puede cargarse ah\u00ed. \u00c1brala en una pesta\u00f1a nueva.', open:'Abrir en una pesta\u00f1a nueva' },
    pt: { title:'Habilite os cookies', desc:'Este site precisa de cookies para carregar. Habilite os cookies nas configura\u00e7\u00f5es do seu navegador e recarregue a p\u00e1gina.', hint:'Se voc\u00ea abriu esta p\u00e1gina de dentro de um aplicativo, o navegador integrado desse aplicativo pode estar bloqueando os cookies. Abra o endere\u00e7o abaixo no seu navegador habitual.', copy:'Copiar endere\u00e7o', copied:'Copiado', frameTitle:'Abra esta p\u00e1gina diretamente', frameDesc:'Esta p\u00e1gina est\u00e1 sendo exibida dentro de outro site e n\u00e3o pode ser carregada ali. Abra-a em uma nova aba.', open:'Abrir em uma nova aba' },
    fr: { title:'Activez les cookies', desc:'Ce site a besoin des cookies pour se charger. Activez les cookies dans les param\u00e8tres de votre navigateur et rechargez la page.', hint:'Si vous avez ouvert cette page depuis une application, le navigateur int\u00e9gr\u00e9 de cette application bloque peut-\u00eatre les cookies. Ouvrez l\u2019adresse ci-dessous dans votre navigateur habituel.', copy:'Copier l\u2019adresse', copied:'Copi\u00e9', frameTitle:'Ouvrez cette page directement', frameDesc:'Cette page est affich\u00e9e \u00e0 l\u2019int\u00e9rieur d\u2019un autre site et ne peut pas s\u2019y charger. Ouvrez-la dans un nouvel onglet.', open:'Ouvrir dans un nouvel onglet' },
    de: { title:'Bitte Cookies aktivieren', desc:'Diese Website ben\u00f6tigt Cookies zum Laden. Aktivieren Sie Cookies in Ihren Browser-Einstellungen und laden Sie die Seite neu.', hint:'Wenn Sie diese Seite aus einer App heraus ge\u00f6ffnet haben, blockiert der integrierte Browser dieser App m\u00f6glicherweise Cookies. \u00d6ffnen Sie die untenstehende Adresse in Ihrem gewohnten Browser.', copy:'Adresse kopieren', copied:'Kopiert', frameTitle:'Bitte \u00f6ffnen Sie diese Seite direkt', frameDesc:'Diese Seite wird innerhalb einer anderen Website angezeigt und kann dort nicht geladen werden. \u00d6ffnen Sie sie in einem neuen Tab.', open:'In neuem Tab \u00f6ffnen' },
    ru: { title:'\u0412\u043a\u043b\u044e\u0447\u0438\u0442\u0435 \u0444\u0430\u0439\u043b\u044b cookie', desc:'\u0414\u043b\u044f \u0437\u0430\u0433\u0440\u0443\u0437\u043a\u0438 \u044d\u0442\u043e\u0433\u043e \u0441\u0430\u0439\u0442\u0430 \u043d\u0443\u0436\u043d\u044b \u0444\u0430\u0439\u043b\u044b cookie. \u0412\u043a\u043b\u044e\u0447\u0438\u0442\u0435 \u0438\u0445 \u0432 \u043d\u0430\u0441\u0442\u0440\u043e\u0439\u043a\u0430\u0445 \u0431\u0440\u0430\u0443\u0437\u0435\u0440\u0430 \u0438 \u043f\u0435\u0440\u0435\u0437\u0430\u0433\u0440\u0443\u0437\u0438\u0442\u0435 \u0441\u0442\u0440\u0430\u043d\u0438\u0446\u0443.', hint:'\u0415\u0441\u043b\u0438 \u0432\u044b \u043e\u0442\u043a\u0440\u044b\u043b\u0438 \u044d\u0442\u0443 \u0441\u0442\u0440\u0430\u043d\u0438\u0446\u0443 \u0432\u043d\u0443\u0442\u0440\u0438 \u043f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\u0438\u044f, \u0432\u0441\u0442\u0440\u043e\u0435\u043d\u043d\u044b\u0439 \u0431\u0440\u0430\u0443\u0437\u0435\u0440 \u044d\u0442\u043e\u0433\u043e \u043f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\u0438\u044f \u043c\u043e\u0436\u0435\u0442 \u0431\u043b\u043e\u043a\u0438\u0440\u043e\u0432\u0430\u0442\u044c cookie. \u041e\u0442\u043a\u0440\u043e\u0439\u0442\u0435 \u0430\u0434\u0440\u0435\u0441 \u043d\u0438\u0436\u0435 \u0432 \u0441\u0432\u043e\u0451\u043c \u043e\u0431\u044b\u0447\u043d\u043e\u043c \u0431\u0440\u0430\u0443\u0437\u0435\u0440\u0435.', copy:'\u0421\u043a\u043e\u043f\u0438\u0440\u043e\u0432\u0430\u0442\u044c \u0430\u0434\u0440\u0435\u0441', copied:'\u0421\u043a\u043e\u043f\u0438\u0440\u043e\u0432\u0430\u043d\u043e', frameTitle:'\u041e\u0442\u043a\u0440\u043e\u0439\u0442\u0435 \u044d\u0442\u0443 \u0441\u0442\u0440\u0430\u043d\u0438\u0446\u0443 \u043d\u0430\u043f\u0440\u044f\u043c\u0443\u044e', frameDesc:'\u042d\u0442\u0430 \u0441\u0442\u0440\u0430\u043d\u0438\u0446\u0430 \u043f\u043e\u043a\u0430\u0437\u0430\u043d\u0430 \u0432\u043d\u0443\u0442\u0440\u0438 \u0434\u0440\u0443\u0433\u043e\u0433\u043e \u0441\u0430\u0439\u0442\u0430 \u0438 \u043d\u0435 \u043c\u043e\u0436\u0435\u0442 \u0442\u0430\u043c \u0437\u0430\u0433\u0440\u0443\u0437\u0438\u0442\u044c\u0441\u044f. \u041e\u0442\u043a\u0440\u043e\u0439\u0442\u0435 \u0435\u0451 \u0432 \u043d\u043e\u0432\u043e\u0439 \u0432\u043a\u043b\u0430\u0434\u043a\u0435.', open:'\u041e\u0442\u043a\u0440\u044b\u0442\u044c \u0432 \u043d\u043e\u0432\u043e\u0439 \u0432\u043a\u043b\u0430\u0434\u043a\u0435' },
    it: { title:'Abilita i cookie', desc:'Questo sito ha bisogno dei cookie per caricarsi. Abilita i cookie nelle impostazioni del browser e ricarica la pagina.', hint:'Se hai aperto questa pagina dall\u2019interno di un\u2019app, il browser integrato di quell\u2019app potrebbe bloccare i cookie. Apri l\u2019indirizzo qui sotto nel browser che usi di solito.', copy:'Copia indirizzo', copied:'Copiato', frameTitle:'Apri questa pagina direttamente', frameDesc:'Questa pagina \u00e8 mostrata all\u2019interno di un altro sito e l\u00ec non pu\u00f2 caricarsi. Aprila in una nuova scheda.', open:'Apri in una nuova scheda' },
    tr: { title:'L\u00fctfen \u00e7erezleri etkinle\u015ftirin', desc:'Bu sitenin y\u00fcklenmesi i\u00e7in \u00e7erezler gerekir. Taray\u0131c\u0131 ayarlar\u0131n\u0131zdan \u00e7erezleri etkinle\u015ftirin ve sayfay\u0131 yeniden y\u00fckleyin.', hint:'Bu sayfay\u0131 bir uygulaman\u0131n i\u00e7inden a\u00e7t\u0131ysan\u0131z, o uygulaman\u0131n yerle\u015fik taray\u0131c\u0131s\u0131 \u00e7erezleri engelliyor olabilir. A\u015fa\u011f\u0131daki adresi her zaman kulland\u0131\u011f\u0131n\u0131z taray\u0131c\u0131da a\u00e7\u0131n.', copy:'Adresi kopyala', copied:'Kopyaland\u0131', frameTitle:'L\u00fctfen bu sayfay\u0131 do\u011frudan a\u00e7\u0131n', frameDesc:'Bu sayfa ba\u015fka bir sitenin i\u00e7inde g\u00f6steriliyor ve orada y\u00fcklenemiyor. Sayfay\u0131 yeni bir sekmede a\u00e7\u0131n.', open:'Yeni sekmede a\u00e7' },
    pl: { title:'W\u0142\u0105cz pliki cookie', desc:'Ta strona potrzebuje plik\u00f3w cookie, aby si\u0119 za\u0142adowa\u0107. W\u0142\u0105cz je w ustawieniach przegl\u0105darki i od\u015bwie\u017c stron\u0119.', hint:'Je\u015bli ta strona zosta\u0142a otwarta wewn\u0105trz aplikacji, wbudowana przegl\u0105darka tej aplikacji mo\u017ce blokowa\u0107 pliki cookie. Otw\u00f3rz poni\u017cszy adres w swojej zwyk\u0142ej przegl\u0105darce.', copy:'Kopiuj adres', copied:'Skopiowano', frameTitle:'Otw\u00f3rz t\u0119 stron\u0119 bezpo\u015brednio', frameDesc:'Ta strona jest wy\u015bwietlana wewn\u0105trz innej witryny i nie mo\u017ce si\u0119 tam za\u0142adowa\u0107. Otw\u00f3rz j\u0105 w nowej karcie.', open:'Otw\u00f3rz w nowej karcie' },
    vi: { title:'Vui l\u00f2ng b\u1eadt cookie', desc:'Trang n\u00e0y c\u1ea7n cookie \u0111\u1ec3 t\u1ea3i. Vui l\u00f2ng b\u1eadt cookie trong c\u00e0i \u0111\u1eb7t tr\u00ecnh duy\u1ec7t v\u00e0 t\u1ea3i l\u1ea1i trang.', hint:'N\u1ebfu b\u1ea1n m\u1edf trang n\u00e0y t\u1eeb b\u00ean trong m\u1ed9t \u1ee9ng d\u1ee5ng, tr\u00ecnh duy\u1ec7t t\u00edch h\u1ee3p c\u1ee7a \u1ee9ng d\u1ee5ng \u0111\u00f3 c\u00f3 th\u1ec3 \u0111ang ch\u1eb7n cookie. H\u00e3y m\u1edf \u0111\u1ecba ch\u1ec9 b\u00ean d\u01b0\u1edbi b\u1eb1ng tr\u00ecnh duy\u1ec7t b\u1ea1n th\u01b0\u1eddng d\u00f9ng.', copy:'Sao ch\u00e9p \u0111\u1ecba ch\u1ec9', copied:'\u0110\u00e3 sao ch\u00e9p', frameTitle:'Vui l\u00f2ng m\u1edf tr\u1ef1c ti\u1ebfp trang n\u00e0y', frameDesc:'Trang n\u00e0y \u0111ang hi\u1ec3n th\u1ecb b\u00ean trong m\u1ed9t trang web kh\u00e1c v\u00e0 kh\u00f4ng th\u1ec3 t\u1ea3i \u1edf \u0111\u00f3. H\u00e3y m\u1edf trang n\u00e0y trong m\u1ed9t th\u1ebb m\u1edbi.', open:'M\u1edf trong th\u1ebb m\u1edbi' },
    th: { title:'\u0e42\u0e1b\u0e23\u0e14\u0e40\u0e1b\u0e34\u0e14\u0e43\u0e0a\u0e49\u0e07\u0e32\u0e19\u0e04\u0e38\u0e01\u0e01\u0e35\u0e49', desc:'\u0e40\u0e27\u0e47\u0e1a\u0e44\u0e0b\u0e15\u0e4c\u0e19\u0e35\u0e49\u0e15\u0e49\u0e2d\u0e07\u0e43\u0e0a\u0e49\u0e04\u0e38\u0e01\u0e01\u0e35\u0e49\u0e40\u0e1e\u0e37\u0e48\u0e2d\u0e42\u0e2b\u0e25\u0e14 \u0e42\u0e1b\u0e23\u0e14\u0e40\u0e1b\u0e34\u0e14\u0e43\u0e0a\u0e49\u0e07\u0e32\u0e19\u0e04\u0e38\u0e01\u0e01\u0e35\u0e49\u0e43\u0e19\u0e01\u0e32\u0e23\u0e15\u0e31\u0e49\u0e07\u0e04\u0e48\u0e32\u0e40\u0e1a\u0e23\u0e32\u0e27\u0e4c\u0e40\u0e0b\u0e2d\u0e23\u0e4c\u0e41\u0e25\u0e49\u0e27\u0e42\u0e2b\u0e25\u0e14\u0e2b\u0e19\u0e49\u0e32\u0e19\u0e35\u0e49\u0e43\u0e2b\u0e21\u0e48', hint:'\u0e2b\u0e32\u0e01\u0e04\u0e38\u0e13\u0e40\u0e1b\u0e34\u0e14\u0e2b\u0e19\u0e49\u0e32\u0e19\u0e35\u0e49\u0e08\u0e32\u0e01\u0e20\u0e32\u0e22\u0e43\u0e19\u0e41\u0e2d\u0e1b \u0e40\u0e1a\u0e23\u0e32\u0e27\u0e4c\u0e40\u0e0b\u0e2d\u0e23\u0e4c\u0e43\u0e19\u0e15\u0e31\u0e27\u0e02\u0e2d\u0e07\u0e41\u0e2d\u0e1b\u0e19\u0e31\u0e49\u0e19\u0e2d\u0e32\u0e08\u0e1a\u0e25\u0e47\u0e2d\u0e01\u0e04\u0e38\u0e01\u0e01\u0e35\u0e49 \u0e42\u0e1b\u0e23\u0e14\u0e40\u0e1b\u0e34\u0e14\u0e17\u0e35\u0e48\u0e2d\u0e22\u0e39\u0e48\u0e14\u0e49\u0e32\u0e19\u0e25\u0e48\u0e32\u0e07\u0e43\u0e19\u0e40\u0e1a\u0e23\u0e32\u0e27\u0e4c\u0e40\u0e0b\u0e2d\u0e23\u0e4c\u0e17\u0e35\u0e48\u0e04\u0e38\u0e13\u0e43\u0e0a\u0e49\u0e15\u0e32\u0e21\u0e1b\u0e01\u0e15\u0e34', copy:'\u0e04\u0e31\u0e14\u0e25\u0e2d\u0e01\u0e17\u0e35\u0e48\u0e2d\u0e22\u0e39\u0e48', copied:'\u0e04\u0e31\u0e14\u0e25\u0e2d\u0e01\u0e41\u0e25\u0e49\u0e27', frameTitle:'\u0e42\u0e1b\u0e23\u0e14\u0e40\u0e1b\u0e34\u0e14\u0e2b\u0e19\u0e49\u0e32\u0e19\u0e35\u0e49\u0e42\u0e14\u0e22\u0e15\u0e23\u0e07', frameDesc:'\u0e2b\u0e19\u0e49\u0e32\u0e19\u0e35\u0e49\u0e41\u0e2a\u0e14\u0e07\u0e2d\u0e22\u0e39\u0e48\u0e20\u0e32\u0e22\u0e43\u0e19\u0e40\u0e27\u0e47\u0e1a\u0e44\u0e0b\u0e15\u0e4c\u0e2d\u0e37\u0e48\u0e19 \u0e08\u0e36\u0e07\u0e42\u0e2b\u0e25\u0e14\u0e17\u0e35\u0e48\u0e19\u0e35\u0e48\u0e44\u0e21\u0e48\u0e44\u0e14\u0e49 \u0e42\u0e1b\u0e23\u0e14\u0e40\u0e1b\u0e34\u0e14\u0e2b\u0e19\u0e49\u0e32\u0e19\u0e35\u0e49\u0e43\u0e19\u0e41\u0e17\u0e47\u0e1a\u0e43\u0e2b\u0e21\u0e48', open:'\u0e40\u0e1b\u0e34\u0e14\u0e43\u0e19\u0e41\u0e17\u0e47\u0e1a\u0e43\u0e2b\u0e21\u0e48' },
    id: { title:'Harap aktifkan cookie', desc:'Situs ini memerlukan cookie untuk dimuat. Aktifkan cookie di pengaturan peramban Anda lalu muat ulang halaman ini.', hint:'Jika Anda membuka halaman ini dari dalam sebuah aplikasi, peramban bawaan aplikasi tersebut mungkin memblokir cookie. Buka alamat di bawah ini dengan peramban yang biasa Anda gunakan.', copy:'Salin alamat', copied:'Tersalin', frameTitle:'Harap buka halaman ini secara langsung', frameDesc:'Halaman ini ditampilkan di dalam situs lain dan tidak dapat dimuat di sana. Buka halaman ini di tab baru.', open:'Buka di tab baru' },
    ar: { title:'\u064a\u0631\u062c\u0649 \u062a\u0641\u0639\u064a\u0644 \u0645\u0644\u0641\u0627\u062a \u062a\u0639\u0631\u064a\u0641 \u0627\u0644\u0627\u0631\u062a\u0628\u0627\u0637', desc:'\u064a\u062d\u062a\u0627\u062c \u0647\u0630\u0627 \u0627\u0644\u0645\u0648\u0642\u0639 \u0625\u0644\u0649 \u0645\u0644\u0641\u0627\u062a \u062a\u0639\u0631\u064a\u0641 \u0627\u0644\u0627\u0631\u062a\u0628\u0627\u0637 \u0644\u0643\u064a \u064a\u064f\u062d\u0645\u0651\u0644. \u064a\u0631\u062c\u0649 \u062a\u0641\u0639\u064a\u0644\u0647\u0627 \u0641\u064a \u0625\u0639\u062f\u0627\u062f\u0627\u062a \u0627\u0644\u0645\u062a\u0635\u0641\u062d \u062b\u0645 \u0625\u0639\u0627\u062f\u0629 \u062a\u062d\u0645\u064a\u0644 \u0627\u0644\u0635\u0641\u062d\u0629.', hint:'\u0625\u0630\u0627 \u0641\u062a\u062d\u062a \u0647\u0630\u0647 \u0627\u0644\u0635\u0641\u062d\u0629 \u0645\u0646 \u062f\u0627\u062e\u0644 \u0623\u062d\u062f \u0627\u0644\u062a\u0637\u0628\u064a\u0642\u0627\u062a\u060c \u0641\u0642\u062f \u064a\u062d\u062c\u0628 \u0627\u0644\u0645\u062a\u0635\u0641\u062d \u0627\u0644\u0645\u062f\u0645\u062c \u0641\u064a \u0630\u0644\u0643 \u0627\u0644\u062a\u0637\u0628\u064a\u0642 \u0645\u0644\u0641\u0627\u062a \u062a\u0639\u0631\u064a\u0641 \u0627\u0644\u0627\u0631\u062a\u0628\u0627\u0637. \u0627\u0641\u062a\u062d \u0627\u0644\u0639\u0646\u0648\u0627\u0646 \u0623\u062f\u0646\u0627\u0647 \u0641\u064a \u0645\u062a\u0635\u0641\u062d\u0643 \u0627\u0644\u0645\u0639\u062a\u0627\u062f.', copy:'\u0646\u0633\u062e \u0627\u0644\u0639\u0646\u0648\u0627\u0646', copied:'\u062a\u0645 \u0627\u0644\u0646\u0633\u062e', frameTitle:'\u064a\u0631\u062c\u0649 \u0641\u062a\u062d \u0647\u0630\u0647 \u0627\u0644\u0635\u0641\u062d\u0629 \u0645\u0628\u0627\u0634\u0631\u0629', frameDesc:'\u062a\u064f\u0639\u0631\u0636 \u0647\u0630\u0647 \u0627\u0644\u0635\u0641\u062d\u0629 \u062f\u0627\u062e\u0644 \u0645\u0648\u0642\u0639 \u0622\u062e\u0631 \u0648\u0644\u0627 \u064a\u0645\u0643\u0646 \u062a\u062d\u0645\u064a\u0644\u0647\u0627 \u0647\u0646\u0627\u0643. \u0627\u0641\u062a\u062d\u0647\u0627 \u0641\u064a \u0639\u0644\u0627\u0645\u0629 \u062a\u0628\u0648\u064a\u0628 \u062c\u062f\u064a\u062f\u0629.', open:'\u0641\u062a\u062d \u0641\u064a \u0639\u0644\u0627\u0645\u0629 \u062a\u0628\u0648\u064a\u0628 \u062c\u062f\u064a\u062f\u0629' },
    hi: { title:'\u0915\u0943\u092a\u092f\u093e \u0915\u0941\u0915\u0940\u095b \u0938\u0915\u094d\u0937\u092e \u0915\u0930\u0947\u0902', desc:'\u0907\u0938 \u0938\u093e\u0907\u091f \u0915\u094b \u0932\u094b\u0921 \u0939\u094b\u0928\u0947 \u0915\u0947 \u0932\u093f\u090f \u0915\u0941\u0915\u0940\u095b \u091a\u093e\u0939\u093f\u090f\u0964 \u0915\u0943\u092a\u092f\u093e \u0905\u092a\u0928\u0947 \u092c\u094d\u0930\u093e\u0909\u095b\u0930 \u0915\u0940 \u0938\u0947\u091f\u093f\u0902\u0917 \u092e\u0947\u0902 \u0915\u0941\u0915\u0940\u095b \u0938\u0915\u094d\u0937\u092e \u0915\u0930\u0947\u0902 \u0914\u0930 \u092a\u0947\u091c \u092b\u093f\u0930 \u0938\u0947 \u0932\u094b\u0921 \u0915\u0930\u0947\u0902\u0964', hint:'\u092f\u0926\u093f \u0906\u092a\u0928\u0947 \u092f\u0939 \u092a\u0947\u091c \u0915\u093f\u0938\u0940 \u0910\u092a \u0915\u0947 \u092d\u0940\u0924\u0930 \u0938\u0947 \u0916\u094b\u0932\u093e \u0939\u0948, \u0924\u094b \u0909\u0938 \u0910\u092a \u0915\u093e \u0905\u0902\u0924\u0930\u094d\u0928\u093f\u0939\u093f\u0924 \u092c\u094d\u0930\u093e\u0909\u095b\u0930 \u0915\u0941\u0915\u0940\u095b \u0930\u094b\u0915 \u0930\u0939\u093e \u0939\u094b \u0938\u0915\u0924\u093e \u0939\u0948\u0964 \u0928\u0940\u091a\u0947 \u0926\u093f\u092f\u093e \u0917\u092f\u093e \u092a\u0924\u093e \u0905\u092a\u0928\u0947 \u0938\u093e\u092e\u093e\u0928\u094d\u092f \u092c\u094d\u0930\u093e\u0909\u095b\u0930 \u092e\u0947\u0902 \u0916\u094b\u0932\u0947\u0902\u0964', copy:'\u092a\u0924\u093e \u0915\u0949\u092a\u0940 \u0915\u0930\u0947\u0902', copied:'\u0915\u0949\u092a\u0940 \u0939\u094b \u0917\u092f\u093e', frameTitle:'\u0915\u0943\u092a\u092f\u093e \u0907\u0938 \u092a\u0947\u091c \u0915\u094b \u0938\u0940\u0927\u0947 \u0916\u094b\u0932\u0947\u0902', frameDesc:'\u092f\u0939 \u092a\u0947\u091c \u0915\u093f\u0938\u0940 \u0926\u0942\u0938\u0930\u0940 \u0938\u093e\u0907\u091f \u0915\u0947 \u0905\u0902\u0926\u0930 \u0926\u093f\u0916\u093e\u092f\u093e \u091c\u093e \u0930\u0939\u093e \u0939\u0948 \u0914\u0930 \u0935\u0939\u093e\u0901 \u0932\u094b\u0921 \u0928\u0939\u0940\u0902 \u0939\u094b \u0938\u0915\u0924\u093e\u0964 \u0907\u0938\u0947 \u0928\u090f \u091f\u0948\u092c \u092e\u0947\u0902 \u0916\u094b\u0932\u0947\u0902\u0964', open:'\u0928\u090f \u091f\u0948\u092c \u092e\u0947\u0902 \u0916\u094b\u0932\u0947\u0902' }
  };
  // Is a page of another site anywhere around this one?  Reading its address
  // throws; some old browsers answer undefined instead.
  function inAnotherSite(){
    try {
      for(var w=window; w!==w.parent; w=w.parent){
        if(!w.parent.location.href) return true;
      }
    } catch(_) { return true; }
    return false;
  }
  // later: draw it in so many milliseconds; the report goes out now.
  function showCookieError(detail, later){
    _bcDebug('cookie_err', detail || undefined);
    if(later) setTimeout(drawCookieError, later);
    else drawCookieError();
  }
  function drawCookieError(){
    revealNow(); // same contract as showError: never withhold an error screen
    var c=COOKIE_ERR_I18N[lang]||COOKIE_ERR_I18N.en;
    document.getElementById('spinner').style.display='none';
    document.getElementById('msg').style.display='none';
    document.getElementById('captcha').style.display='none';
    var framed=inAnotherSite();
    var _desc=document.getElementById('cookieErrDesc');
    document.getElementById('cookieErrTitle').textContent=framed?c.frameTitle:c.title;
    _desc.textContent=framed?c.frameDesc:c.desc;
    // "Enable cookies in your settings" is not an instruction an in-app
    // browser can follow -- the app turned cookies off and the visitor has no
    // setting to reach.  In-app WebViews are most of what lands here, with
    // old mobile Safari and hardened desktop browsers behind them.  So name
    // the case, and offer the one move that works: open the address somewhere
    // else.  Show the address too, because an in-app browser usually has no
    // address bar to copy from.
    //
    // Guarded on each element: an operator's overlay copy of challenge.html
    // (= /usr/share/unmask/challenge/, which wins over the embedded asset)
    // may predate these nodes, and a missing one must not take the error
    // screen down with it.
    var _hint=document.getElementById('cookieErrHint');
    var _url=document.getElementById('cookieErrUrl');
    var _copy=document.getElementById('cookieErrCopy');
    var _href='';
    try { _href=location.href; } catch(_) {}
    if(framed){
      var _open=document.createElement('a');
      _open.href=_href; _open.target='_blank'; _open.rel='noopener';
      _open.textContent=c.open;
      if(_hint) _hint.textContent='';
      (_hint||_desc).appendChild(document.createTextNode(' '));
      (_hint||_desc).appendChild(_open);
    } else if(_hint) _hint.textContent=c.hint;
    // The address stays below the link: a frame may be barred from opening a
    // tab, and the link then does nothing.
    if(_url&&_copy){
      _url.textContent=_href;
      _copy.textContent=c.copy;
      // Selecting the text is the fallback, not an error path: clipboard
      // writes are commonly denied in exactly the browsers that land here,
      // and a visitor can finish a selection by hand -- a dead button leaves
      // them nothing.
      var _select=function(){
        try {
          var r=document.createRange(); r.selectNodeContents(_url);
          var sel=window.getSelection(); sel.removeAllRanges(); sel.addRange(r);
        } catch(_) {}
      };
      _copy.onclick=function(){
        try {
          if(navigator.clipboard&&navigator.clipboard.writeText){
            navigator.clipboard.writeText(_href).then(function(){_copy.textContent=c.copied;},_select);
            return;
          }
        } catch(_) {}
        _select();
      };
    }
    document.getElementById('cookieErr').style.display='block';
  }

  // --- headless browser detection ---
  var flags=0;
  if(/[?&]_test_bot=1/.test(location.search))flags=31;
  if(navigator.webdriver)flags|=1;
  if(navigator.plugins&&navigator.plugins.length===0)flags|=2;
  if(!navigator.languages||navigator.languages.length===0)flags|=4;
  if(screen.width===0||screen.height===0)flags|=8;
  // bit 16 (!window.chrome) was disabled on 2026-05-01 because Android WebView apps
  // (Yahoo, NAVER, Daum, etc.) triggered many false positives.  Uncomment if revived.
  // if(/Chrome/.test(navigator.userAgent)&&!window.chrome)flags|=16;

  // The server rewrites the /*__CAPTCHA_FORCE__*/"none" placeholder at serve time.
  // Any value other than "none" (= ja4_bot / honeypot / banned / protected / rate_limit / test)
  // means skip PoW and force CAPTCHA.  The reason is kept for dashboard stats.
  // (the old ?c=1 URL query couldn't be detected via location.search because internal rewrite
  //  doesn't reflect it in the URL bar, so we moved to a placeholder approach; URL stays clean)
  var forceReason = (window.UNMASK && window.UNMASK.force_reason) || 'none';
  // chMode is the single source of truth for the challenge chain.  The admin
  // picks it per axis (UA filter / JA4 / honeypot / protected / rate-limit /
  // no-match) so what the operator configured is what actually runs — bot
  // signal presence no longer silently downgrades the chain.
  //   "captcha_only"       : straight to CAPTCHA (PoW skipped)
  //   "pow_only"           : PoW only (lightweight; issues _bv on success)
  //   "pow_then_captcha"   : PoW then CAPTCHA chain (no _bv until CAPTCHA passes)
  //   "deny"               : we never reach here (the subrequest returned 403)
  var chMode = (window.UNMASK && window.UNMASK.challenge_mode) || 'pow_then_captcha';

  // bvPhaseForCaptchaPass: phase name to report when /verify returns ok=1.
  // Format: 'bv_' + chMode value (= bv_pow_then_captcha / bv_captcha_only / ...).
  // chMode-aligned naming means adding a new challenge_mode in the future
  // (e.g. pow_then_behavioral) automatically yields a distinct phase without
  // touching this code — the server-side allowedPhases list is the only place
  // that needs to learn about the new value.
  function bvPhaseForCaptchaPass(){
    return 'bv_' + chMode;
  }

  _bcDebug('load', { force_reason: forceReason, chmode: chMode });

  // Can this document write a cookie at all?  Ask now, before asking the
  // visitor for anything.
  //
  // Every way out of this page ends in a _bv write -- PoW, CAPTCHA, the
  // flags>=3 branch -- so a document with no usable cookie jar cannot pass by
  // any route, and the only honest thing to do is say so.  That used to be
  // discovered after the proof-of-work had been solved: the visitor spent the
  // CPU and was then told it was for nothing.
  //
  // Every failure measured before this went in had the same shape: a
  // one-byte cookie with no attributes failed alongside the pass cookie.  So
  // the jar is unavailable to the document rather than too full or refusing
  // that particular value, which is why a throwaway probe finds it at load
  // just as well as the real write does later.  navigator.cookieEnabled read
  // true throughout, and is deliberately not consulted here.
  //
  // Named apart from the _jarLen of the post-PoW check below: `var` is
  // function-scoped, so sharing the name would make one read as the other.
  var _jarProbeOK=false, _jarProbeLen=null;
  try {
    document.cookie='_bvt=1;path=/;SameSite=Lax';
    _jarProbeOK=/(?:^|;\s*)_bvt=/.test(document.cookie);
    document.cookie='_bvt=;path=/;expires=Thu, 01 Jan 1970 00:00:00 GMT;SameSite=Lax';
  } catch(_) { _jarProbeOK=false; }
  try { _jarProbeLen=document.cookie.length; } catch(_) {}
  if(!_jarProbeOK){
    showCookieError({
      probe_at: 'load',               // vs 'pass' = the write after the PoW
      control_cookie_ok: false,
      bv_secure: location.protocol === 'https:',
      cookie_jar_len: _jarProbeLen
    });
    return;
  }

  // The jar works.  May this page put the pass in it?  On http not where the
  // https side of the site holds one: that cookie is Secure, so this page
  // neither sees it nor may set another of its name (RFC 6265bis), and what
  // the visitor solves here would be thrown away, under a screen that tells
  // them to turn on the cookies they have on.  They have passed, and the same
  // address on https knows them.
  if(passIsOnHttps()){
    leave('https://'+location.host+location.pathname+location.search+location.hash);
    return;
  }

  // Solved here twice in a row, and the request for this page still brought no
  // pass: the browser took the cookie and asks without it, and no solve will
  // change that.  Firefox loads a page this way, out of sight, to draw its
  // picture for the new tab, and the challenge went round in there for the
  // thirty seconds that is given.  A proxy or a CDN that takes the cookies out
  // of the requests is the other case, and there somebody waits for a word.
  // Firefox takes the picture two and a half seconds after the page is there:
  // without the focus the word comes later than that, so what goes into the
  // new tab is this page at work and not an error nobody has.
  if(solvedBefore>=2&&window.UNMASK&&window.UNMASK.bv_sent===0){
    forgetSolved();
    showCookieError({ probe_at: 'request' }, document.hasFocus() ? 0 : 5000);
    return;
  }

  // Solved over and over, with the pass on the request each time.  Such a
  // visitor used to go round, once a second on a fast machine, for as long as
  // they looked on.  Now they are told, and may try again: the count starts over
  // with the next load.
  // After five, where the pass is good at the address the request came from
  // (bv_good): nginx does not take what the daemon hands out, and the next is no
  // better.  Where it is not, the address changes with every request and nothing
  // carries the pass over (a protected path, no JA4, rebind switched off).  That
  // ends by itself, once an exit comes round that was solved for: with a few
  // hundred of them, mostly within a hundred.
  // Not under a limit on the rate (rate_limit, reuse_limit): that lets them in
  // by itself, once there is room again.
  var _most=window.UNMASK&&window.UNMASK.bv_good===1?5:100;
  if(chMode==='pow_only'&&solvedBefore>=_most&&!/_limit$/.test(forceReason)){
    forgetSolved();
    _bcDebug('error', { kind: 'pass_not_taken', error_msg: 'solved ' + solvedBefore + ' times in a row, and the pass was not taken', chmode: chMode });
    giveUp('(E-PASS)');
    return;
  }

  // ============================================================
  // Abandonment tracking.
  //
  // A visitor who closes the tab or hits Back mid-challenge leaves no trace:
  // the phase chain simply stops, which looks identical to a bot that fetched
  // the page and never ran the JS.  That ambiguity makes the one question
  // worth asking -- are we losing real people to the wait, and at which step
  // -- unanswerable from the counts alone.  Report the departure with the
  // phase it happened in and how long the visitor had been waiting.
  //
  // pagehide rather than beforeunload: beforeunload is unreliable on mobile
  // (a backgrounded tab may be discarded without firing it) and blocks the
  // bfcache.  visibilitychange->hidden covers the tab-switch-then-killed case
  // that pagehide can miss.  Whichever runs first wins; `left` makes it fire
  // at most once.
  //
  // Which UI gesture it was (Back vs close vs a link) is deliberately not
  // guessed: browsers do not expose that, and a wrong label is worse than no
  // label.  What matters for tuning is the phase and the elapsed time.
  (function(){
    var left = false;
    function abandon(via, ev){
      // Passing navigates away on purpose -- that is a success, not a
      // departure, and counting it would drown the signal we came for.  Nor
      // is the reload this page asks for itself when its token has expired
      // (__unmaskReloading): the visitor is still here.
      if (left || window.__unmaskPassed || window.__unmaskReloading) return;
      left = true;
      // Two different clocks, and the gap between them is itself a finding.
      //
      // elapsed_ms (added by _bcDebug) is when this handler RAN.  The PoW
      // yields between batches, but an event that arrives mid-batch waits for
      // the loop to release the thread, so the handler can run measurably
      // later than the visitor acted -- which is why a departure during the
      // final batch surfaces just after the solve and reads as "left right
      // after passing".
      //
      // event.timeStamp is when the browser CREATED the event, i.e. when the
      // visitor actually left, and it does not shift when the handler is
      // delayed (measured: a 600ms blocked thread put 474ms between the two).
      // Reporting both makes "when they left" and "when we noticed" separable
      // -- and the difference doubles as a read on how much the PoW is
      // holding the UI.
      // No bfcache / persisted flag here.  It is the one hint a browser gives
      // about a Back navigation, but a challenge page is served no-store and
      // is therefore never bfcache-eligible, so the flag can only ever read
      // false -- a field that looks like evidence and carries none.  Whether
      // the visitor went back or closed is answered instead by what the server
      // sees next: a Back lands them on another page and produces a follow-up
      // request; a close produces silence.
      var extra = {
        abandon_phase: window.__unmaskPhase || 'load',
        // pagehide = left the page (navigated away or closed; not coming back)
        // hidden   = tab backgrounded (they may well return)
        abandon_via: via,
        chmode: chMode
      };
      try {
        if (ev && typeof ev.timeStamp === 'number' && ev.timeStamp > 0) {
          // Relative to the page's own start, matching elapsed_ms's origin,
          // so the two are directly comparable.
          extra.left_at_ms = Math.round(ev.timeStamp);
          if (typeof performance !== 'undefined' && performance.now) {
            extra.notice_delay_ms = Math.max(0, Math.round(performance.now() - ev.timeStamp));
          }
        }
      } catch (_) { /* timeStamp is optional; never lose the beacon over it */ }
      _bcDebug('abandon', extra);
    }
    window.addEventListener('pagehide', function(e){
      abandon('pagehide', e);
    });
    document.addEventListener('visibilitychange', function(e){
      if (document.visibilityState === 'hidden') abandon('hidden', e);
    });
  })();

  if (chMode === 'captcha_only') {
    showCaptcha('chain');
    return;
  }
  // chainPoWThenCaptcha: when true, the PoW success path branches into
  // showCaptcha() instead of issuing _bv.  captchaAfterPow names the
  // CAPTCHA the solve hands off to, for that chain and for the page's own
  // escalation below; the proof-of-work always comes first, because the
  // daemon takes no CAPTCHA answer for a chain that ran one without it.
  var chainPoWThenCaptcha = (chMode === 'pow_then_captcha');
  var captchaAfterPow = chainPoWThenCaptcha ? 'pow_then_captcha' : '';

  // flags >= 3 -> bot decision -> show CAPTCHA (after the proof-of-work the
  // chain owes: a flagged client is asked for more than the posture, never
  // less)
  if(flags>=3){
    var rc=0;
    try{var m2=document.cookie.match(/_br=(\d+)/);if(m2)rc=parseInt(m2[1]);}catch(e){}
    // Not the reload below for a page that answered a form (returnToForm):
    // there is no pass yet to go back to the form with, and what the reload
    // opens is not the form.
    if(rc>=2 || (window.UNMASK && window.UNMASK.form_back === 1)){
      // Used to show the CAPTCHA here, before any proof-of-work; the chain's
      // own hand-off keeps its name when it is the chain that asked.
      if(!captchaAfterPow) captchaAfterPow = 'flags_retry';
    } else {
      // _br retry counter: independent of _bv server-validity windows.  365 days
      // is "practically permanent"; the server only ever reads this to count
      // recent JS-side challenge attempts, never to authenticate.
      var exp=new Date(Date.now()+86400000*365);
      document.cookie='_br='+(rc+1)+';path=/;expires='+exp.toUTCString()+';SameSite=Lax';
      // _br set check: if we can't write, the page reloads forever, so show an error and give up
      var _br_set_ok = /(?:^|;\s*)_br=/.test(document.cookie);
      if (!_br_set_ok) {
        showCookieError();
        return;
      }
      setTimeout(function(){passAndRedirect();},2000);
      return;
    }
  }

  // --- Proof-of-Work (= SHA-256 hashcash style.  unix-second granularity since 2026-05) ---
  //   issued = window.UNMASK.issued_at  (= server unix seconds; falls back to
  //            client clock only when the server forgot to inject the field)
  //   seed   = "<issued>_unmask"        (= bit-identical to cookies.go server side)
  //   target = leading-zero-bits >= window.UNMASK.pow_difficulty (default 18)
  //   nonce  = incremented until SHA-256(seed + ":" + nonce) meets the target
  // Using server-supplied issued_at keeps the visitor's wall clock out of the
  // loop, so a wildly wrong client time can't poison the seed or the cookie's
  // first segment.
  var issuedAt = (window.UNMASK && window.UNMASK.issued_at) || Math.floor(Date.now()/1000);
  // Difficulty comes from settings.Challenge.PowDifficulty (= default 18 bits)
  // via window.UNMASK.pow_difficulty.
  var powDiff=(window.UNMASK && window.UNMASK.pow_difficulty) || 18;
  // seed is SERVER-supplied (= PowSeed(bvSecret, clientIP, issued)): the client
  // cannot derive it (no secret), so the PoW can't be precomputed offline, and
  // it is bound to this IP so a solved cookie can't be reused from another IP.
  var seed=(window.UNMASK && window.UNMASK.pow_seed) || '';

  // ---- pure JS SHA-256 (= RFC 6234). 32-byte output. ~150 lines. ----
  var SHA256_K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);
  var SHA256_W = new Uint32Array(64);
  // UTF-8 encode by hand rather than through TextEncoder.  TextEncoder does
  // not exist in every browser this page has to work in -- EdgeHTML shipped it
  // neither on the window nor in a worker -- and here a missing one is fatal
  // rather than degraded: sha256 IS the proof of work, so the visitor sits on
  // a challenge that can never complete, reloads, and gets the same thing.
  // Observed in production as `'TextEncoder' is not defined` at line 3 of the
  // worker blob, from an Edge 18 client that never passed.
  function utf8Bytes(str){
    var out=[], i, c, lo;
    for(i=0;i<str.length;i++){
      c=str.charCodeAt(i);
      if(c<0x80){ out.push(c); continue; }
      if(c<0x800){ out.push(0xc0|(c>>6),0x80|(c&0x3f)); continue; }
      // A code point past the BMP arrives as a surrogate pair; anything else
      // in that range is unpaired and encodes as U+FFFD, which is what
      // TextEncoder does with it too.
      if(c>=0xd800&&c<0xdc00){
        lo=(i+1<str.length)?str.charCodeAt(i+1):0;
        if(lo>=0xdc00&&lo<0xe000){
          c=0x10000+((c-0xd800)<<10)+(lo-0xdc00); i++;
          out.push(0xf0|(c>>18),0x80|((c>>12)&0x3f),0x80|((c>>6)&0x3f),0x80|(c&0x3f));
          continue;
        }
        c=0xfffd;
      } else if(c>=0xdc00&&c<0xe000){ c=0xfffd; }
      out.push(0xe0|(c>>12),0x80|((c>>6)&0x3f),0x80|(c&0x3f));
    }
    return new Uint8Array(out);
  }
  // sha256Compress: one 64-byte block of p, at off, into the eight-word
  // state h.  The compression function on its own, so the proof-of-work can
  // run it on a buffer it keeps (powHasher) instead of on a fresh encoding of
  // a fresh string per nonce.
  function sha256Compress(h, p, off){
    var W=SHA256_W;
    for(var i=0;i<16;i++){ W[i]=(p[off+i*4]<<24)|(p[off+i*4+1]<<16)|(p[off+i*4+2]<<8)|p[off+i*4+3]; }
    for(var i=16;i<64;i++){
      var w15=W[i-15], w2=W[i-2];
      var s0=((w15>>>7)|(w15<<25))^((w15>>>18)|(w15<<14))^(w15>>>3);
      var s1=((w2>>>17)|(w2<<15))^((w2>>>19)|(w2<<13))^(w2>>>10);
      W[i]=(W[i-16]+s0+W[i-7]+s1)>>>0;
    }
    var a=h[0],b=h[1],cc=h[2],dd=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for(var i=0;i<64;i++){
      var S1=((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7));
      var ch=(e&f)^(~e&g);
      var t1=(hh+S1+ch+SHA256_K[i]+W[i])>>>0;
      var S0=((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10));
      var mj=(a&b)^(a&cc)^(b&cc);
      var t2=(S0+mj)>>>0;
      hh=g; g=f; f=e; e=(dd+t1)>>>0; dd=cc; cc=b; b=a; a=(t1+t2)>>>0;
    }
    h[0]=(h[0]+a)>>>0; h[1]=(h[1]+b)>>>0; h[2]=(h[2]+cc)>>>0; h[3]=(h[3]+dd)>>>0;
    h[4]=(h[4]+e)>>>0; h[5]=(h[5]+f)>>>0;  h[6]=(h[6]+g)>>>0; h[7]=(h[7]+hh)>>>0;
  }
  // powHasher(seed) returns n -> the number of leading zero bits of
  // SHA-256(seed + ":" + n), the figure the proof-of-work compares with the
  // difficulty -- bit for bit what hashing the string gives, computed
  // without building the string.  The loop used to make a string, a byte
  // array and two typed arrays for every nonce, and the allocation cost
  // more than the arithmetic.  Here the prefix (seed and colon) is encoded
  // once; the blocks it fills whole are compressed once, into a midstate
  // (a 64-character seed fills one); and per nonce only the digits, the
  // padding and the length are written into one kept buffer, and the
  // remaining block or two compressed from the midstate.
  function powHasher(seed){
    var pre=utf8Bytes(seed+':');
    var full=pre.length-(pre.length%64);
    var mid=new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
    for(var c=0;c<full;c+=64) sha256Compress(mid,pre,c);
    var tail=pre.length-full;
    // Room for the prefix tail, sixteen digits, the 0x80, and the length.
    var buf=new Uint8Array(Math.ceil((tail+16+9)/64)*64);
    for(var i=0;i<tail;i++) buf[i]=pre[full+i];
    var st=new Uint32Array(8), digits=new Uint8Array(16);
    return function(n){
      var nd=0, m=n;
      if(m===0){ digits[0]=48; nd=1; }
      while(m>0){ var d=m%10; digits[nd++]=48+d; m=(m-d)/10; }
      var p=tail;
      while(nd>0) buf[p++]=digits[--nd];
      var msgLen=full+p;
      buf[p++]=0x80;
      var padded=Math.ceil((p+8)/64)*64;
      for(var z=p;z<padded-4;z++) buf[z]=0;
      var bitLen=msgLen*8;
      buf[padded-4]=(bitLen>>>24)&0xff; buf[padded-3]=(bitLen>>>16)&0xff;
      buf[padded-2]=(bitLen>>>8)&0xff;  buf[padded-1]=bitLen&0xff;
      st.set(mid);
      for(var c=0;c<padded;c+=64) sha256Compress(st,buf,c);
      var bits=0;
      for(var i=0;i<8;i++){ if(st[i]===0){ bits+=32; continue; } return bits+Math.clz32(st[i]); }
      return bits;
    };
  }
  // ---- PoW solve loop ----
  //
  // Runs in a Web Worker when one can be created, and only falls back to the
  // UI thread when it cannot.  The fallback has to yield with setTimeout so
  // the page stays responsive, and THAT is what produced the long tail in
  // production: browsers clamp a background tab's setTimeout to 1s, so a
  // visitor who switched tabs paid ~1s per 5000-iteration batch -- about 52
  // seconds for the default difficulty instead of under one.  Before this
  // change the solve-time histogram carried a distinct cluster right where
  // that arithmetic predicts, with a further group beyond it; device speed
  // alone produces a smooth tail, not a bump.
  //
  // A worker needs no yielding at all -- it cannot block the UI thread -- so
  // the clamp never applies and the loop runs flat out whether or not the tab
  // is visible.
  var nonce=0, target=0;
  // Expected work to find powDiff leading-zero bits is 2^powDiff, so a fixed
  // 10M cap locks out legitimate visitors once the operator raises difficulty
  // (2^24 = 16.7M > 10M -> ~half never solve and loop).  Scale the budget to
  // ~8x the expectation (>99.9% solve) with a 10M floor for the default (18).
  var BATCH=5000, MAX_ITER=Math.max(10000000, Math.pow(2, powDiff) * 8);
  // Reveal the progress bar -- the visitor sees something moving instead of a
  // static "Loading..." that reads like a hung page (= ~6% of legitimate
  // browsers abandon the challenge during this loop with no other signal in
  // the logs, see hunt's load-then-silent investigation 2026-05-25).
  // The expected nonce on a successful solve is ~2^(powDiff-1) on average
  // (= geometric distribution mean for a leading-zero-bit target).  We scale
  // the bar against that midpoint and clamp at 95% so the bar can keep moving
  // forward even when the solve runs longer than average -- jumping to 100%
  // only on completion avoids the "stuck at 100%" look that suggests a freeze.
  var powBar=document.getElementById('powProgress');
  var powFill=document.getElementById('powProgressFill');
  var powExpectedAvg=Math.pow(2, Math.max(1, powDiff - 1));
  if(powBar){ powBar.style.opacity='1'; }
  function powProgress(n){
    if(!powFill) return;
    powFill.style.width=Math.min(95, Math.round((n/powExpectedAvg)*60))+'%';
  }

  // The worker source is built from the same functions this file already
  // defines, so there is exactly one SHA-256 implementation to keep correct.
  function solveInWorker(){
    return new Promise(function(resolve, reject){
      // Every function the worker calls has to be injected here.  sha256's own
      // dependency was missed once already -- it reached for TextEncoder,
      // which the worker scope did not have -- and the failure mode is silent:
      // the worker dies, the catch below falls back to the yielding UI-thread
      // loop, and the visitor pays the slow path the worker exists to avoid.
      var src='var SHA256_K=new Uint32Array(['+Array.prototype.join.call(SHA256_K,',')+']);'+
        'var SHA256_W=new Uint32Array(64);'+
        utf8Bytes.toString()+sha256Compress.toString()+powHasher.toString()+
        'onmessage=function(e){'+
        'var seed=e.data.seed,diff=e.data.diff,max=e.data.max,batch=e.data.batch;'+
        'var bitsOf=powHasher(seed);'+
        'for(var n=0;n<max;n++){'+
        'if(bitsOf(n)>=diff){postMessage({found:n});return;}'+
        'if(n%batch===0&&n>0)postMessage({progress:n});'+
        '}postMessage({found:0});};';
      var url, w;
      try {
        url=URL.createObjectURL(new Blob([src],{type:'application/javascript'}));
        w=new Worker(url);
      } catch(e) {
        if(url) URL.revokeObjectURL(url);
        reject(e);
        return;
      }
      var done=function(){ try{w.terminate();}catch(_){ } URL.revokeObjectURL(url); };
      w.onmessage=function(ev){
        if(ev.data.progress!==undefined){ powProgress(ev.data.progress); return; }
        done();
        resolve(ev.data.found);
      };
      w.onerror=function(err){ done(); reject(err); };
      w.postMessage({seed:seed, diff:powDiff, max:MAX_ITER, batch:BATCH});
    });
  }

  try {
    target = await solveInWorker();
  } catch(e) {
    // No worker (very old browser, or a page CSP that forbids blob: workers).
    // Same loop as before, yielding so the tab stays usable -- and paying the
    // background-tab clamp if the visitor looks away.
    target = 0;
    nonce = 0;
    var bitsOf=powHasher(seed);
    while(nonce<MAX_ITER){
      var batchEnd=Math.min(nonce+BATCH, MAX_ITER);
      for(;nonce<batchEnd;nonce++){
        if(bitsOf(nonce)>=powDiff){ target=nonce; nonce=MAX_ITER; break; }
      }
      if(target>0)break;
      powProgress(nonce);
      await new Promise(function(r){setTimeout(r,0);});
    }
  }
  if(powFill){ powFill.style.width='100%'; }

  // cookie token: <issued_unix>.pow2.<nonce>.<flags> (= 4 segments).
  //   parts[0] = issuance unix seconds (= server-injected via window.UNMASK.issued_at).
  //   parts[1] = "pow2" marker (= server / C plugin branches into the SHA-256 verify path).
  //   parts[2] = nonce in base36 (= server verifies by recomputing SHA-256(seed+":"+nonce)).
  //   parts[3] = flags base36.
  var tok=issuedAt+'.pow2.'+target.toString(36)+'.'+flags.toString(36);

  // elapsed = the pure solve time, captured before any display hold, and it
  // is what every beacon reports.  The old floor re-measured after its own
  // sleep, so a 1.5s hold read as a plausible 1.5s solve and hid itself in
  // the metrics for weeks.
  var elapsed=Date.now()-start;

  // Branch by chain mode.  Two distinct phases because they mean different things:
  //   - 'pow_pass'    : PoW solved + handing off to next stage (= midpoint; still unauthenticated.
  //                     _bv is NOT issued here; the server issues it on the next stage pass)
  //   - 'bv_pow_only' : PoW solved + _bv issued client-side (= terminal; authentication complete
  //                     via the challenge_mode=pow_only route)
  // "Total PoW solved" is SUM(phase IN ('bv_pow_only','pow_pass')); _bv issuance attribution is
  // phase-level (bv_<chMode>) so the funnel doesn't need JSON_EXTRACT.
  // The CAPTCHA leg branches BEFORE the display floor below: it needs the
  // visitor's hands, and holding a solved spinner in front of a task would be
  // pure added latency.
  if (captchaAfterPow) {
    powProof = tok;
    _bcDebug('pow_pass', { pow_iterations: target, pow_elapsed_ms: elapsed, token_flags: flags });
    showCaptcha(captchaAfterPow);
    return;
  }

  // Display floor (visible style), part 1 of 2: paint the completed state now.
  // The WAIT itself is deferred until after the pass cookie is written -- see
  // part 2.  Splitting them is the whole point: this half is cosmetic and
  // belongs at the moment the solve lands.
  //
  // The spinner keeps turning and the words do not change.  Stopping the
  // spinner left the visitor on a still frame for the hold AND the navigation
  // that follows, because the spinner passAndRedirect starts lives inside the
  // CAPTCHA card, which a PoW-only pass never showed.  The line already says
  // the site is loading, which stays true throughout; advancing it to
  // "connecting" was a change without a difference that cost a real reflow,
  // and a "verified" tick reads backwards on a screen that deliberately never
  // told the visitor a check was running.
  //
  // The bar fills to 100% and stays: powProgress() clamps at 95% while
  // solving, nothing wrote the final 100%, and a fast solve left it dissolving
  // nearly empty, which reads as the progress resetting.
  var minDisp = (window.UNMASK && window.UNMASK.pow_min_display_ms) || 0;
  var holdUntil = (!_invisible && minDisp > 0) ? start + minDisp : 0;
  if (holdUntil) {
    try {
      var _pf=document.getElementById('powProgressFill'); if (_pf) _pf.style.width='100%';
    } catch (_) {}
  }

  // Capture the prior _bv (the accumulated per-IP signature list) BEFORE the
  // shadow-eviction below clears path=/, so this solve's token can be appended
  // to it rather than replacing it (= roaming-client accumulation).
  var _bvOld = (document.cookie.match(/(?:^|;\s*)_bv=([^;]*)/) || [])[1] || '';

  // Evict stale `_bv` at every ancestor directory of orig_path before setting
  // the fresh one.  Browsers send cookies in path-specificity order (longest
  // path first), so an old `_bv=...` at /foo/bar/ would sort ahead of our new
  // entry at / on every request to /foo/bar/* and a stale value would wedge
  // verification (= the server-side iteration fix accepts ANY valid cookie,
  // but cleaning up the shadow leaves a single canonical `_bv` in the jar).
  try {
    var op = (window.UNMASK && window.UNMASK.orig_path) || '/';
    var qm = op.indexOf('?'); if (qm >= 0) op = op.slice(0, qm);
    var segs = op.split('/').filter(function(s){ return s.length > 0; });
    var paths = ['/'];
    for (var i = 0; i < segs.length; i++) {
      paths.push('/' + segs.slice(0, i + 1).join('/') + '/');
    }
    for (var j = 0; j < paths.length; j++) {
      document.cookie = '_bv=;path=' + paths[j] +
        ';expires=Thu, 01 Jan 1970 00:00:00 GMT;SameSite=Lax';
    }
  } catch (_) { /* best effort */ }

  // _bv browser lifetime: fixed 365 days (= practically permanent).  The real
  // expiration gate is the server's PowCookieValidSeconds window evaluated at
  // each request against the embedded `issued_at` field, so a settings change
  // takes effect on the very next request rather than waiting for in-flight
  // cookies to expire client-side.  Date.now() here only controls the browser
  // Max-Age cap (= unrelated to authentication / signature validation).
  var exp2=new Date(Date.now()+86400000*365);
  var _bvSecure = (location.protocol === 'https:') ? ';Secure' : '';
  // Prepend this solve's token to the prior list, keep at most 8
  // (= cookies.MaxBVEntries), skip blanks + an exact dup.  Server + native
  // plugin any-match the "~"-list, so each network the client solved on stays
  // passed and switching 5G<->wifi doesn't re-challenge.
  var _bvMax = (window.UNMASK && window.UNMASK.bv_max_entries) | 0;
  if (_bvMax < 1 || _bvMax > 16) { _bvMax = 8; } // clamp to the verifier ceiling; default
  var _bvList = tok, _bvN = 1;
  if (_bvOld) {
    var _bvP = _bvOld.split('~');
    for (var _k = 0; _k < _bvP.length && _bvN < _bvMax; _k++) {
      if (_bvP[_k] && _bvP[_k] !== tok) { _bvList += '~' + _bvP[_k]; _bvN++; }
    }
  }
  // PoW completion + cookie set (read back immediately to verify the set succeeded)
  var _bvSet=function(){
    document.cookie='_bv='+_bvList+';path=/;expires='+exp2.toUTCString()+';SameSite=Lax'+_bvSecure;
    return /(?:^|;\s*)_bv=/.test(document.cookie);
  };
  var _bv_set_ok = _bvSet();
  if (!_bv_set_ok) {
    // The jar took a cookie at load, so what stands in the way may be a _bv
    // the daemon set (a solved CAPTCHA, a pass carried to a new address) and
    // a proxy or load balancer before the site marked HttpOnly, as some do
    // with every cookie: no script may replace such a one, for the year it
    // lives.  The daemon may, and takes it away when asked.
    try {
      await Promise.race([
        ask(API_BASE + '/bv-clear', { method:'POST', headers:{'Content-Type':'application/json'}, body:'{}' }),
        new Promise(function(r){ setTimeout(r, 5000); })
      ]);
    } catch (_) {}
    _bv_set_ok = _bvSet();
  }
  _bcDebug('bv_pow_only', { pow_iterations: target, pow_elapsed_ms: elapsed, cookie_set_ok: _bv_set_ok, token_flags: flags });
  // Fetch the roaming-rebind credential (_bvj) for this solve.  The server
  // gates it on the _bv we just set, so this must run after the cookie write.
  // keepalive lets the Set-Cookie land even if the redirect below wins the
  // race; failures are non-fatal (the next network change re-challenges as
  // before, same as without the feature).  The body is named JSON like every
  // other post of this page: the daemon refuses any other type, the kind of
  // POST another site's page can make a browser send.  It says two things.
  // Which seed was solved for: behind a proxy that gives each connection an
  // exit of its own, this call comes from another address than the page went
  // to, and the seed is what the daemon knows that address by.  And whether
  // the credential the browser has did not help (bvj_refused): this solve's
  // takes its place then.
  var _bvjAsked = null, _bvjRefused = (window.UNMASK && window.UNMASK.bvj_refused) | 0;
  if (_bv_set_ok) {
    try { _bvjAsked = ask(API_BASE + '/bvj', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ seed: seed, refused: _bvjRefused }), keepalive:true }).catch(function(){}); } catch (_) {}
  }

  // If the cookie can't be written, reloading won't help, so show an error and give up.
  //
  // Reaching here means something narrower than "cookies are blocked": the
  // probe at load wrote a throwaway cookie and read it back, so the jar works
  // and it is THIS write that failed.  Three candidates remain, and they
  // differ only in what the beacon can see -- the Secure attribute, the value
  // length, and a jar with no room left.  So write a minimal control cookie
  // (no Secure, a few bytes) and report it with the two lengths.
  //
  // An earlier version of this comment claimed the page had already written
  // _br and read it back.  That only holds on the flags>=3 branch; for an
  // ordinary visitor _bv is the session's first cookie write, so there was no
  // such evidence, and every failure measured under it turned out to be a jar
  // that had never worked.  The load probe now covers that case, which is
  // what makes the question here a genuinely narrow one.  (A fourth, a _bv no
  // script may replace, was out of the way before the second write above.)
  if (!_bv_set_ok) {
    var _ctlOK = null, _jarLen = null;
    try {
      document.cookie = '_bvt=1;path=/;SameSite=Lax';
      _ctlOK = /(?:^|;\s*)_bvt=/.test(document.cookie);
      document.cookie = '_bvt=;path=/;expires=Thu, 01 Jan 1970 00:00:00 GMT;SameSite=Lax';
    } catch (_) { _ctlOK = false; }
    try { _jarLen = document.cookie.length; } catch (_) {}
    showCookieError({
      probe_at: 'pass',               // vs 'load' = the probe before the PoW
      control_cookie_ok: _ctlOK,      // a tiny non-Secure cookie, written just now
      bv_value_len: _bvList.length,   // what we tried to store
      bv_secure: _bvSecure !== '',    // whether Secure was on the write
      cookie_jar_len: _jarLen         // how full the jar is for this host
    });
    return;
  }
  // Redirect as soon as the cookie is written.  There used to be a floor of
  // 800ms here, padding a fast solve out so the "verified" beat could be seen
  // -- but the beat does not need padding: location.replace keeps this page
  // painted (checkmark + "connecting") until the destination renders, so the
  // visitor sees it either way.  Nothing else needs the delay: the pass beacon
  // goes out via sendBeacon (or fetch keepalive) and the /bvj request sets
  // keepalive precisely so the redirect may win the race.
  // Display floor, part 2 of 2: the wait.  It runs HERE, after the pass cookie
  // is written and the beacon is away, never before.
  //
  // It used to sit at the solve, ahead of all of that, so a visitor who closed
  // the tab during a hold WE imposed lost the solve they had already paid for:
  // no _bv, no bv_pow_only, and an abandon beacon instead.  The hour it
  // shipped, abandonment jumped several times over -- an effect big enough to
  // mask a real improvement underneath it.
  //
  // Deferring it costs nothing: the cookie write and the beacon are
  // synchronous or keepalive, so the only thing between them and the redirect
  // is this cosmetic pause, and leaving during it now keeps the pass.
  if (holdUntil) {
    var _left = holdUntil - Date.now();
    if (_left > 0) { await new Promise(function(r){ setTimeout(r, _left); }); }
  }

  // The challenge had come back for an address just solved for, or the
  // credential did not help, as it goes where each request leaves from an
  // address of its own: this pass will not be taken at the next one either, and
  // what gets the visitor through is the new credential.  So the page is not
  // asked for again before that is here.  A browser that does not know
  // keepalive (Firefox before 133) drops the call when it leaves, and never had
  // one.
  if ((solvedBefore || _bvjRefused) && _bvjAsked) {
    await Promise.race([_bvjAsked, new Promise(function(r){ setTimeout(r, 5000); })]);
  }

  setTimeout(function(){ noteSolved(); passAndRedirect(); },0);
})().catch(function(e){ if (window.__unmaskStopped) window.__unmaskStopped(e); });
