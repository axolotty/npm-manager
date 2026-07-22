// Filtrage instantané de la liste des hosts, côté client.
//
// Tout est déjà dans le DOM (les instances sont interrogées au rendu) : filtrer
// ici évite un aller-retour serveur, donc une nouvelle interrogation de toutes
// les instances distantes à chaque frappe.
//
// En JS séparé : la CSP interdit les scripts inline, et c'est très bien ainsi.

(function () {
  var table = document.getElementById('hosts-table');
  if (!table) return;

  var search = document.getElementById('host-filter');
  var instance = document.getElementById('instance-filter');
  var counter = document.getElementById('host-count');
  var noMatch = document.getElementById('no-match');
  var rows = Array.prototype.slice.call(table.tBodies[0].rows);

  function apply() {
    var term = (search.value || '').trim().toLowerCase();
    var wanted = instance ? instance.value : '';
    var shown = 0;

    rows.forEach(function (row) {
      var matchText = !term || row.dataset.search.indexOf(term) !== -1;
      var matchInst = !wanted || row.dataset.instance === wanted;
      var visible = matchText && matchInst;
      row.classList.toggle('filtered-out', !visible);
      if (visible) shown++;
    });

    counter.textContent = shown === rows.length
      ? rows.length + ' host' + (rows.length > 1 ? 's' : '')
      : shown + ' / ' + rows.length;

    // La table garde son en-tête quand tout est filtré : sans ce message,
    // l'écran donnerait l'impression d'un chargement qui a échoué.
    var empty = shown === 0;
    if (noMatch) noMatch.hidden = !empty;
    table.hidden = empty;
  }

  search.addEventListener('input', apply);
  if (instance) instance.addEventListener('change', apply);

  // Échap vide le champ — raccourci attendu sur un filtre.
  search.addEventListener('keydown', function (event) {
    if (event.key === 'Escape' && search.value) {
      search.value = '';
      apply();
    }
  });

  apply();
})();
