/*
 * The column chooser: which columns of a table are shown, chosen by whoever is reading it.
 *
 * A table starts with the few columns most people scan; the rest are a switch away in a
 * "Columns" menu beside it. A hidden column still searches and sorts as before, and its value
 * is in the expanded row or the details page - nothing is dropped, only folded away.
 *
 * The choice is kept in this browser's localStorage, per person (the signed-in username the
 * page carries) and per table, keyed by column rather than by position so that a column added
 * to the table later does not shift anybody's choice onto the wrong one. Storage that is not
 * there (a private window, a locked-down browser) just means the defaults every time.
 *
 * The menu is a Bootstrap dropdown, so its button carries aria-expanded and Escape closes it;
 * inside it is a fieldset of labelled check boxes, reached with Tab.
 */
(function (window, $) {
    'use strict';

    var PREFIX = 'cert-alert.columns.';

    function user() {
        var meta = document.querySelector('meta[name="cert-alert-user"]');
        return meta ? meta.getAttribute('content') : 'anonymous';
    }

    function load(key) {
        try {
            var raw = window.localStorage.getItem(key);
            return raw ? JSON.parse(raw) : {};
        } catch (ignored) {
            return {};
        }
    }

    function save(key, state) {
        try {
            window.localStorage.setItem(key, JSON.stringify(state));
        } catch (ignored) {
            // Nowhere to keep it: the choice lasts as long as the page.
        }
    }

    function forget(key) {
        try {
            window.localStorage.removeItem(key);
        } catch (ignored) {
            // As above.
        }
    }

    /**
     * Builds the chooser.
     *
     * @param options.container where the menu goes
     * @param options.id        the table's name, for the stored choice and element ids
     * @param options.columns   [{key, label, visible}] - visible is the default
     * @param options.set       function (key, visible) that shows or hides one column
     * @param options.changed   called once after any change, to redraw what depends on it
     */
    function attach(options) {
        var container = options.container;
        if (!container || !options.columns.length) {
            return null;
        }
        var storageKey = PREFIX + user() + '.' + options.id;
        var stored = load(storageKey);
        var state = {};
        options.columns.forEach(function (column) {
            state[column.key] = Object.prototype.hasOwnProperty.call(stored, column.key)
                ? !!stored[column.key] : column.visible;
        });

        function applyAll() {
            options.columns.forEach(function (column) {
                options.set(column.key, state[column.key]);
            });
            if (options.changed) {
                options.changed();
            }
        }

        var base = 'columns-' + options.id;
        var esc = CertAlert.escapeHtml;
        var items = options.columns.map(function (column, index) {
            var id = base + '-' + index;
            return '<div class="form-check">'
                + '<input class="form-check-input" type="checkbox" id="' + id + '" data-column="' + esc(column.key) + '"'
                + (state[column.key] ? ' checked' : '') + '>'
                + '<label class="form-check-label" for="' + id + '">' + esc(column.label) + '</label></div>';
        }).join('');

        container.innerHTML = '<div class="dropdown">'
            + '<button type="button" class="btn btn-sm" id="' + base + '-toggle" data-bs-toggle="dropdown"'
            + ' data-bs-auto-close="outside" aria-expanded="false" aria-haspopup="true">'
            + '<svg class="icon me-1" aria-hidden="true"><use href="#icon-columns"></use></svg>Columns</button>'
            + '<div class="dropdown-menu dropdown-menu-end column-chooser-menu" aria-labelledby="' + base + '-toggle">'
            + '<fieldset><legend>Columns shown</legend>' + items + '</fieldset>'
            + '<div class="dropdown-divider"></div>'
            + '<button type="button" class="btn btn-link btn-sm p-0 column-chooser-reset">Back to the default columns</button>'
            + '</div></div>';

        $(container).on('change', 'input[data-column]', function () {
            state[this.getAttribute('data-column')] = this.checked;
            save(storageKey, state);
            options.set(this.getAttribute('data-column'), this.checked);
            if (options.changed) {
                options.changed();
            }
        });
        $(container).on('click', '.column-chooser-reset', function () {
            forget(storageKey);
            options.columns.forEach(function (column) {
                state[column.key] = column.visible;
                $(container).find('input[data-column="' + column.key + '"]').prop('checked', column.visible);
            });
            applyAll();
        });

        applyAll();
        return {state: state};
    }

    /**
     * The chooser for a DataTables table: every column with a header, bar the row-expand
     * one, keyed by its data property. Defaults are the columns' own `visible`.
     */
    function forDataTable(table, columns, container, id) {
        var choosable = [];
        table.columns().every(function (index) {
            var definition = columns[index] || {};
            var label = $(this.header()).text().trim();
            if ((definition.className || '').split(' ').indexOf('expand') >= 0 || !label) {
                return;
            }
            choosable.push({
                key: definition.chooserKey || String(this.dataSrc()),
                label: label,
                visible: definition.visible !== false,
                index: index
            });
        });
        var byKey = {};
        choosable.forEach(function (column) {
            byKey[column.key] = column.index;
        });
        return attach({
            container: container,
            id: id,
            columns: choosable,
            set: function (key, visible) {
                // false: no redraw per column; the table is adjusted once, below.
                table.column(byKey[key]).visible(visible, false);
            },
            changed: function () {
                table.columns.adjust();
            }
        });
    }

    window.CertAlert = window.CertAlert || {};
    window.CertAlert.ColumnChooser = {attach: attach, forDataTable: forDataTable};
})(window, jQuery);
