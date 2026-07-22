// Confirmation avant les actions destructrices. En JS séparé : la CSP interdit
// les gestionnaires inline (onclick=...), et c'est très bien ainsi.
document.querySelectorAll('form[data-confirm]').forEach(function (form) {
  form.addEventListener('submit', function (event) {
    if (!window.confirm(form.getAttribute('data-confirm'))) {
      event.preventDefault();
    }
  });
});
