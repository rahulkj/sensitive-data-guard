/**
 * sensitive-data-guard site interactions
 * - Mobile nav toggle
 * - Copy install command
 * - Footer year
 */
(function () {
  'use strict';

  // Footer year
  var yearEl = document.getElementById('footer-year');
  if (yearEl) {
    yearEl.textContent = String(new Date().getFullYear());
  }

  // Mobile nav
  var toggle = document.querySelector('.nav-toggle');
  var navLinks = document.getElementById('nav-links');

  function closeNav() {
    if (!toggle || !navLinks) return;
    toggle.classList.remove('active');
    toggle.setAttribute('aria-expanded', 'false');
    toggle.setAttribute('aria-label', 'Open menu');
    navLinks.classList.remove('open');
    document.body.classList.remove('nav-open');
  }

  function openNav() {
    if (!toggle || !navLinks) return;
    toggle.classList.add('active');
    toggle.setAttribute('aria-expanded', 'true');
    toggle.setAttribute('aria-label', 'Close menu');
    navLinks.classList.add('open');
    document.body.classList.add('nav-open');
  }

  if (toggle && navLinks) {
    toggle.addEventListener('click', function () {
      var isOpen = navLinks.classList.contains('open');
      if (isOpen) {
        closeNav();
      } else {
        openNav();
      }
    });

    // Close when a nav link is clicked
    navLinks.addEventListener('click', function (e) {
      var link = e.target.closest('a');
      if (link) {
        closeNav();
      }
    });

    // Close on Escape
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && navLinks.classList.contains('open')) {
        closeNav();
        toggle.focus();
      }
    });

    // Reset nav state when resizing to desktop
    var mql = window.matchMedia('(min-width: 769px)');
    function handleResize(e) {
      if (e.matches) {
        closeNav();
      }
    }
    if (mql.addEventListener) {
      mql.addEventListener('change', handleResize);
    } else if (mql.addListener) {
      mql.addListener(handleResize);
    }
  }

  // Copy button
  var copyButtons = document.querySelectorAll('.copy-btn[data-copy]');
  copyButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var text = btn.getAttribute('data-copy') || '';
      // Decode HTML entities that may appear in the attribute
      var textarea = document.createElement('textarea');
      textarea.innerHTML = text;
      var decoded = textarea.value;

      function showCopied() {
        btn.classList.add('copied');
        var label = btn.querySelector('span');
        var original = label ? label.textContent : 'Copy';
        if (label) label.textContent = 'Copied';
        setTimeout(function () {
          btn.classList.remove('copied');
          if (label) label.textContent = original;
        }, 1600);
      }

      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(decoded).then(showCopied).catch(function () {
          fallbackCopy(decoded, showCopied);
        });
      } else {
        fallbackCopy(decoded, showCopied);
      }
    });
  });

  function fallbackCopy(text, onSuccess) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'absolute';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    try {
      var ok = document.execCommand('copy');
      if (ok) onSuccess();
    } catch (e) {
      // no-op
    }
    document.body.removeChild(ta);
  }
})();
