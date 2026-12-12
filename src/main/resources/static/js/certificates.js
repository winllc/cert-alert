/*
 * Certificates: the inventory, filtered, paged, saved and exported.
 *
 * The filter form is read into one query string, which is everything: the table asks
 * /api/v1/certificates with it, the export posts it to /api/v1/certificates/export, a saved
 * view keeps it, and a scheduled report runs it. Every request carries the CSRF token (set up
 * in directory-table.js; the export form carries its own).
 */
(function (window, $) {
    'use strict';

    var API = CertAlert.url('/api/v1/certificates');
    var VIEWS = CertAlert.url('/api/v1/saved-views');
    var REPORTS = CertAlert.url('/api/v1/admin/reports');
    var PAGE_SIZE = 50;
    var page = 0;
    var totalPages = 0;
    var sort = 'notAfter,asc';
    var selected = {};
    // Columns the reader has switched off (column-chooser.js), by position in the row.
    var hiddenColumns = {};
    var chips = null;

    /** The filter form's controls, the search box in the bar above it included. */
    function filterControls() {
        var form = document.getElementById('certificate-filters');
        return Array.prototype.filter.call(form.elements, function (element) {
            return element.tagName === 'INPUT' || element.tagName === 'SELECT';
        });
    }

    function esc(value) {
        return CertAlert.escapeHtml(value === null || value === undefined ? '' : String(value));
    }

    /** The filters and the order as name and value pairs: only what is set, in the form's order. */
    function filterPairs() {
        var pairs = [];
        $(filterControls()).each(function () {
            if (!this.name || (this.type === 'checkbox' && !this.checked)) {
                return;
            }
            var value = $(this).val();
            if (value !== null && value !== '') {
                pairs.push([this.name, value]);
            }
        });
        if (sort !== 'notAfter,asc') {
            pairs.push(['sort', sort]);
        }
        return pairs;
    }

    /** The form as a query string. */
    function filterQuery() {
        return filterPairs().map(function (pair) {
            return encodeURIComponent(pair[0]) + '=' + encodeURIComponent(pair[1]);
        }).join('&');
    }

    /** Puts a stored query string back into the form. */
    function applyQuery(query) {
        var form = document.getElementById('certificate-filters');
        form.reset();
        sort = 'notAfter,asc';
        (query || '').split('&').forEach(function (pair) {
            if (!pair) {
                return;
            }
            var at = pair.indexOf('=');
            var name = decodeURIComponent(at < 0 ? pair : pair.slice(0, at));
            var value = at < 0 ? '' : decodeURIComponent(pair.slice(at + 1).replace(/\+/g, ' '));
            if (name === 'sort') {
                sort = value;
                return;
            }
            $(filterControls()).filter('[name="' + name.replace(/[^A-Za-z]/g, '') + '"]').each(function () {
                if (this.type === 'checkbox') {
                    if (this.value === value) {
                        this.checked = true;
                    }
                } else {
                    $(this).val(value);
                }
            });
        });
        showSort();
        if (chips) {
            chips.render();
        }
    }

    /** Shows and hides cells to match the column chooser, header and rows alike. */
    function showColumns() {
        $('#certificates tr').each(function () {
            var cells = this.children;
            if (cells.length < 2) {
                return;
            }
            Object.keys(hiddenColumns).forEach(function (index) {
                if (cells[index]) {
                    cells[index].classList.toggle('d-none', !!hiddenColumns[index]);
                }
            });
        });
    }

    /**
     * The export form's fields, as it is sent: the filters and the order as they stand. Its
     * CSRF token stays; the button pressed adds the format.
     */
    function fillExport() {
        var form = $('#certificate-export');
        form.find('input.export-field').remove();
        filterPairs().forEach(function (pair) {
            $('<input type="hidden" class="export-field">').attr('name', pair[0]).val(pair[1]).appendTo(form);
        });
    }

    function showSort() {
        var property = sort.split(',')[0];
        var direction = sort.split(',')[1] === 'desc' ? 'descending' : 'ascending';
        $('#certificates th[data-sort]').each(function () {
            this.setAttribute('aria-sort', this.getAttribute('data-sort') === property ? direction : 'none');
        });
    }

    /**
     * The post-quantum class, where risk analysis is licensed and it has been classified -
     * only where it says something about this row. Nearly every certificate today is
     * quantum-vulnerable, so that is left to the Post-quantum page rather than repeated on
     * every row: a key already non-compliant gets a badge, a post-quantum or hybrid one a
     * quiet note.
     */
    var PQC = {
        NON_COMPLIANT: ['PQ non-compliant', 'badge bg-red-lt'],
        HYBRID: ['PQ hybrid', 'status-quiet'],
        QUANTUM_SAFE: ['Quantum-safe', 'status-quiet status-valid']
    };

    function pqcBadge(row) {
        var known = row.pqcReadiness && PQC[row.pqcReadiness];
        if (!known) {
            return '';
        }
        return '<div><a class="' + known[1] + '" href="' + CertAlert.url('/pqc?pqc=') + encodeURIComponent(row.pqcReadiness)
            + '#pqc-certificates" title="' + esc(row.pqcReason || '') + '">' + esc(known[0]) + '</a></div>';
    }

    function holder(row) {
        var link = row.ownerType === 'SERVER' ? CertAlert.url('/servers/') + row.ownerId : CertAlert.url('/users/') + row.ownerId;
        return '<a href="' + esc(link) + '">' + esc(row.ownerName || row.ownerDn) + '</a>'
            + '<div class="small text-secondary">' + (row.ownerType === 'SERVER' ? 'Server' : 'Person') + '</div>';
    }

    // The request in flight, if any. Typing in the search box or paging quickly starts a new
    // one before the last has answered; the last is abandoned, so a slower, older answer can
    // never arrive after the newer one and replace it - rows, count and pages alike.
    var loading = null;

    function load() {
        var query = filterQuery();
        $('#certificate-count').text('Loading…');
        if (loading) {
            loading.abort();
        }
        var request = loading = $.getJSON(API + '?page=' + page + '&size=' + PAGE_SIZE + (query ? '&' + query : ''));
        request
            .done(function (result) {
                if (request !== loading) {
                    return;
                }
                totalPages = result.totalPages;
                $('#certificate-count').text(result.totalElements + ' certificate' + (result.totalElements === 1 ? '' : 's'));
                $('#certificate-page').text(result.totalPages ? 'Page ' + (result.page + 1) + ' of ' + result.totalPages : '');
                $('#certificates-prev').prop('disabled', result.first);
                $('#certificates-next').prop('disabled', result.last);
                $('#certificates tbody').html(result.content.length ? result.content.map(function (row) {
                    var pick = row.ownerType === 'SERVER'
                        ? '<input class="form-check-input pick" type="checkbox" data-server="' + esc(row.ownerId) + '"'
                            + (selected[row.ownerId] ? ' checked' : '')
                            + ' aria-label="Select the server ' + esc(row.ownerName) + '">'
                        : '';
                    return '<tr><td>' + pick + '</td>'
                        + '<td>' + holder(row) + '</td>'
                        + '<td class="text-break small">' + esc(row.subjectDn) + '</td>'
                        + '<td class="text-break small">' + esc(row.issuerDn) + '</td>'
                        + '<td>' + CertAlert.expiryCell(row.notAfter, row.status) + '</td>'
                        + '<td>' + CertAlert.statusBadge(row.status) + '</td>'
                        + '<td>' + esc(row.keyAlgorithm) + (row.keySize ? ' ' + esc(row.keySize) : '') + pqcBadge(row) + '</td>'
                        + '<td>' + esc(row.hashAlgorithm) + '</td></tr>';
                }).join('') : '<tr><td colspan="8" class="text-secondary">No certificate matches these filters.'
                    + ' Take a filter off above, or press Clear in Filters.</td></tr>');
                showColumns();
                updateBulk();
            })
            .fail(function (xhr) {
                // Abandoned for a newer request: that one says what there is.
                if (xhr.statusText === 'abort' || request !== loading) {
                    return;
                }
                if (!CertAlert.handleUnauthorized(xhr)) {
                    var body = xhr.responseJSON || {};
                    $('#certificate-count').text(body.detail || 'The certificates could not be loaded.');
                }
            })
            .always(function () {
                if (loading === request) {
                    loading = null;
                }
            });
    }

    // --- saved views ------------------------------------------------------------------

    var views = [];

    function loadViews(select) {
        $.getJSON(VIEWS + '?page=certificates').done(function (rows) {
            views = rows;
            $('#saved-views').html('<option value="">Saved views…</option>' + rows.map(function (view) {
                return '<option value="' + esc(view.id) + '">' + esc(view.name) + '</option>';
            }).join(''));
            if (select) {
                $('#saved-views').val(String(select));
            }
            $('#saved-view-delete').prop('disabled', !$('#saved-views').val());
        });
    }

    // --- bulk owner assignment --------------------------------------------------------

    function updateBulk() {
        var count = Object.keys(selected).length;
        // Offered once there is something to offer it to; until then a line says how.
        $('#bulk-contact').prop('hidden', count === 0);
        $('#bulk-contact-hint').prop('hidden', count > 0);
        $('#bulk-contact-submit').prop('disabled', count === 0)
            .text(count ? 'Add to ' + count + ' server' + (count === 1 ? '' : 's') : 'Add to selected');
    }

    // --- scheduled reports ------------------------------------------------------------

    function loadReports() {
        if (!document.getElementById('reports')) {
            return;
        }
        var admin = !!document.getElementById('report-form');
        $.getJSON(REPORTS).done(function (rows) {
            $('#reports tbody').html(rows.length ? rows.map(function (report) {
                var when = report.frequency === 'DAILY' ? 'Daily'
                    : report.frequency === 'WEEKLY' ? 'Weekly, day ' + report.dayOfWeek
                    : 'Monthly, day ' + report.dayOfMonth;
                var actions = admin
                    ? '<button type="button" class="btn btn-sm report-send" data-id="' + esc(report.id) + '">Send now</button> '
                        + '<button type="button" class="btn btn-sm btn-outline-danger report-delete" data-id="' + esc(report.id)
                        + '" aria-label="Delete report ' + esc(report.name) + '">Delete</button>'
                    : '';
                return '<tr><td>' + esc(report.name) + ' <span class="badge bg-secondary-lt">' + esc(report.format) + '</span>'
                    + '<div class="small text-secondary text-break">' + esc(report.query || 'every certificate') + '</div></td>'
                    + '<td class="small">' + esc(report.recipients.join(', ')) + '</td>'
                    + '<td>' + esc(when) + ' at ' + esc(report.hourUtc) + ':00</td>'
                    + '<td>' + (report.enabled ? esc(CertAlert.formatDate(report.nextRunAt)) : 'disabled') + '</td>'
                    + '<td>' + (report.lastRunAt ? esc(CertAlert.formatDate(report.lastRunAt)) + ' &middot; '
                        + (report.lastError ? '<span class="text-danger">' + esc(report.lastError) + '</span>'
                            : esc(report.lastRows) + ' rows') : '<span class="text-secondary">not yet</span>') + '</td>'
                    + '<td class="text-end text-nowrap">' + actions + '</td></tr>';
            }).join('') : '<tr><td colspan="6" class="text-secondary">No scheduled reports.'
                + (admin ? ' Set the filters above, then press New scheduled report to have them emailed.' : '')
                + '</td></tr>');
        });
    }

    function say(target, xhr, fallback) {
        if (!CertAlert.handleUnauthorized(xhr)) {
            var body = xhr.responseJSON || {};
            $(target).text(body.detail || body.message || fallback);
        }
    }

    $(function () {
        if (!document.getElementById('certificates')) {
            return;
        }
        var form = document.getElementById('certificate-filters');
        // What is applied, as chips: drawn when the filters are applied, not as they are
        // typed, since nothing changes until then. Removing one applies the rest.
        chips = CertAlert.FilterPanel.attach({
            panel: document.getElementById('filter-panel'),
            chips: document.getElementById('applied-filters'),
            count: document.getElementById('filter-count'),
            toggle: document.getElementById('filters-toggle'),
            controls: filterControls,
            live: false,
            apply: function () {
                $(form).trigger('submit');
            }
        });
        $('#certificate-filters').on('submit', function (event) {
            event.preventDefault();
            page = 0;
            chips.render();
            load();
        }).on('reset', function () {
            window.setTimeout(function () {
                page = 0;
                sort = 'notAfter,asc';
                showSort();
                chips.render();
                load();
            }, 0);
        });
        // The search box sits in the bar, outside the panel: it searches as it is typed.
        var searchTimer = null;
        $('#f-q').on('input', function () {
            window.clearTimeout(searchTimer);
            searchTimer = window.setTimeout(function () {
                page = 0;
                load();
            }, 400);
        });

        // The columns: the few that are scanned, the rest a switch away. Positions are the
        // table's, the select box first.
        var headers = $('#certificates thead th').toArray();
        CertAlert.ColumnChooser.attach({
            container: document.getElementById('column-chooser'),
            id: 'certificates',
            columns: [
                {key: 'holder', label: 'Holder', visible: true, index: 1},
                {key: 'subject', label: 'Subject', visible: true, index: 2},
                {key: 'issuer', label: 'Issuer', visible: false, index: 3},
                {key: 'expires', label: 'Expires', visible: true, index: 4},
                {key: 'state', label: 'State', visible: true, index: 5},
                {key: 'key', label: 'Key', visible: true, index: 6},
                {key: 'hash', label: 'Hash', visible: false, index: 7}
            ].filter(function (column) {
                return headers[column.index];
            }),
            set: function (key, visible) {
                var index = {holder: 1, subject: 2, issuer: 3, expires: 4, state: 5, key: 6, hash: 7}[key];
                hiddenColumns[index] = !visible;
            },
            changed: showColumns
        });
        $('#certificate-export').on('submit', fillExport);
        $('#certificates-prev').on('click', function () {
            if (page > 0) {
                page--;
                load();
            }
        });
        $('#certificates-next').on('click', function () {
            if (page + 1 < totalPages) {
                page++;
                load();
            }
        });
        $('#certificates thead').on('click', 'button.sort', function () {
            var property = $(this).closest('th').attr('data-sort');
            var current = sort.split(',');
            sort = property + ',' + (current[0] === property && current[1] !== 'desc' ? 'desc' : 'asc');
            showSort();
            page = 0;
            load();
        });

        $('#saved-views').on('change', function () {
            var id = $(this).val();
            $('#saved-view-delete').prop('disabled', !id);
            var view = views.filter(function (v) {
                return String(v.id) === id;
            })[0];
            if (view) {
                applyQuery(view.query);
                $('#saved-view-name').val(view.name);
                page = 0;
                load();
            }
        });
        $('#saved-view-save').on('click', function () {
            $('#saved-view-message').text('');
            // One per press, however quickly it is pressed again (FE-7).
            var sent = CertAlert.whileSending($(this), function () {
                return $.ajax({
                    url: VIEWS,
                    method: 'POST',
                    contentType: 'application/json',
                    data: JSON.stringify({page: 'certificates', name: $('#saved-view-name').val(), query: filterQuery()})
                });
            });
            if (!sent) {
                return;
            }
            sent.done(function (view) {
                $('#saved-view-message').text('Saved "' + view.name + '".');
                loadViews(view.id);
            }).fail(function (xhr) {
                say('#saved-view-message', xhr, 'The view could not be saved.');
            });
        });
        $('#saved-view-delete').on('click', function () {
            var id = $('#saved-views').val();
            if (!id || !window.confirm('Delete this saved view?')) {
                return;
            }
            $.ajax({url: VIEWS + '/' + encodeURIComponent(id), method: 'DELETE'})
                .done(function () {
                    $('#saved-view-message').text('Deleted.');
                    loadViews();
                })
                .fail(function (xhr) {
                    say('#saved-view-message', xhr, 'The view could not be deleted.');
                });
        });

        $('#certificates').on('change', 'input.pick', function () {
            var id = this.getAttribute('data-server');
            if (this.checked) {
                selected[id] = true;
            } else {
                delete selected[id];
            }
            updateBulk();
        });
        $('#select-all').on('change', function () {
            var on = this.checked;
            $('#certificates input.pick').each(function () {
                this.checked = on;
                var id = this.getAttribute('data-server');
                if (on) {
                    selected[id] = true;
                } else {
                    delete selected[id];
                }
            });
            updateBulk();
        });
        $('#bulk-contact').on('submit', function (event) {
            event.preventDefault();
            var ids = Object.keys(selected).map(Number);
            $('#bulk-contact-message').text('');
            // One per press, however quickly it is pressed again (FE-7).
            var sent = CertAlert.whileSending($(this).find('[type=submit]'), function () {
                return $.ajax({
                    url: CertAlert.url('/api/v1/servers/contacts/bulk'),
                    method: 'POST',
                    contentType: 'application/json',
                    data: JSON.stringify({serverIds: ids, email: $('#bulk-contact-email').val()})
                });
            });
            if (!sent) {
                return;
            }
            sent.done(function (result) {
                var said = 'Added to ' + result.added + ' server' + (result.added === 1 ? '' : 's') + '.';
                if (result.alreadyContact.length) {
                    said += ' Already a contact on ' + result.alreadyContact.length + '.';
                }
                if (result.refused.length) {
                    said += ' Not yours to change: ' + result.refused.length + '.';
                }
                $('#bulk-contact-message').text(said);
                selected = {};
                $('#select-all').prop('checked', false);
                load();
            }).fail(function (xhr) {
                say('#bulk-contact-message', xhr, 'The contact could not be added.');
            });
        });

        $('#report-form').on('submit', function (event) {
            event.preventDefault();
            var frequency = $('#report-frequency').val();
            $('#report-message').text('');
            // One per press, however quickly it is pressed again (FE-7).
            var sent = CertAlert.whileSending($(this).find('[type=submit]'), function () {
                return $.ajax({
                    url: REPORTS,
                    method: 'POST',
                    contentType: 'application/json',
                    data: JSON.stringify({
                        name: $('#report-name').val(),
                        query: filterQuery(),
                        format: $('#report-format').val(),
                        recipients: [$('#report-recipients').val()],
                        frequency: frequency,
                        dayOfWeek: frequency === 'WEEKLY' ? 1 : null,
                        dayOfMonth: frequency === 'MONTHLY' ? 1 : null,
                        hourUtc: Number($('#report-hour').val())
                    })
                });
            });
            if (!sent) {
                return;
            }
            sent.done(function () {
                $('#report-message').text('Scheduled.');
                $('#report-name').val('');
                loadReports();
            }).fail(function (xhr) {
                say('#report-message', xhr, 'The report could not be scheduled.');
            });
        });
        $('#reports').on('click', '.report-send', function () {
            // Disabled until the send has finished, so a second press cannot send it twice.
            var $button = $(this).prop('disabled', true);
            $('#report-message').text('Sending…');
            CertAlert.runJob(REPORTS + '/' + encodeURIComponent(this.getAttribute('data-id')) + '/send')
                .done(function () {
                    $('#report-message').text('Sent: queued for the mail server.');
                })
                .fail(function (xhr) {
                    say('#report-message', xhr, 'The report could not be sent.');
                })
                .always(function () {
                    $button.prop('disabled', false);
                    loadReports();
                });
        }).on('click', '.report-delete', function () {
            if (!window.confirm('Delete this scheduled report?')) {
                return;
            }
            $.ajax({url: REPORTS + '/' + encodeURIComponent(this.getAttribute('data-id')), method: 'DELETE'})
                .done(loadReports)
                .fail(function (xhr) {
                    say('#report-message', xhr, 'The report could not be deleted.');
                });
        });

        load();
        loadViews();
        loadReports();
    });
})(window, jQuery);
