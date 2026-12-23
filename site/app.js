(function () {
  var root = document.documentElement;
  var toggle = document.getElementById('theme-toggle');
  var metaTheme = document.getElementById('theme-color-meta');

  function applyTheme(theme) {
    root.setAttribute('data-theme', theme);
    if (toggle) {
      var isDark = theme === 'dark';
      toggle.setAttribute('aria-pressed', String(isDark));
      toggle.setAttribute('aria-label', isDark ? 'Switch to light mode' : 'Switch to dark mode');
    }
    if (metaTheme) {
      metaTheme.setAttribute('content', theme === 'dark' ? '#0D0E10' : '#F7F6F2');
    }
  }

  var initial = root.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
  applyTheme(initial);

  if (toggle) {
    toggle.addEventListener('click', function () {
      var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      applyTheme(next);
      try {
        localStorage.setItem('riglock-theme', next);
      } catch (_) {}
    });
  }

  var copyButtons = document.querySelectorAll('.copy-btn[data-copy]');
  copyButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var text = btn.getAttribute('data-copy') || '';
      var done = function () {
        btn.textContent = 'Copied';
        btn.classList.add('copied');
        window.setTimeout(function () {
          btn.textContent = 'Copy';
          btn.classList.remove('copied');
        }, 1600);
      };

      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done).catch(function () {
          fallbackCopy(text, done);
        });
      } else {
        fallbackCopy(text, done);
      }
    });
  });

  function fallbackCopy(text, cb) {
    var area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand('copy');
      cb();
    } catch (_) {}
    document.body.removeChild(area);
  }
})();
