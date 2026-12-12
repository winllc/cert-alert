/*
 * The Post-quantum page: the drill-down table, its filters, and the policy form.
 *
 * Every "Show" link on the page is a link to this page with the inventory's own filters in the
 * query string (pqc, pqcKey, pqcDueBy, serverId, userId, projectId), so it works as a link, can
 * be bookmarked, and lands here, where the filters are read back into the form and the table.
 */
(function (window, $) {
    'use strict';

    var FILTERS = ['pqc', 'pqcKey', 'pqcDueBy', 'ownerType', 'serverId', 'userId', 'projectId'];

    function escapeHtml(value) {
        return window.CertAlert.escapeHtml(value);
    }

    function csrfHeaders() {
        var token = $('meta[name="_csrf"]').attr('content');
        var header = $('meta[name="_csrf_header"]').attr('content');
        var headers = {};
        if (token && header) {
            headers[header] = token;
        }
        return headers;
    }

    function readFilters() {
        var filters = {};
        $('#pqc-filters').find('input[name], select[name]').each(function () {
            var value = $(this).val();
            if (value) {
                filters[this.name] = value;
            }
        });
        return filters;
    }

    function query(filters) {
        return Object.keys(filters).map(function (key) {
            return encodeURIComponent(key) + '=' + encodeURIComponent(filters[key]);
        }).join('&');
    }

    var ENTITIES = [
        ['serverId', 'Server'],
        ['userId', 'Person'],
        ['projectId', 'Project']
    ];

    /** An entity followed from a breakdown, as a chip that can be taken off. */
    function entityChips(table) {
        var chips = [];
        ENTITIES.forEach(function (entity) {
            var $input = $('#pqc-filters').find('[name="' + entity[0] + '"]');
            if ($input.val()) {
                chips.push({
                    text: entity[1] + ': #' + $input.val(),
                    remove: function () {
                        $input.val('');
                        reload(table);
                    }
                });
            }
        });
        return chips;
    }

    /** The filters in this page's address, into the form. */
    function fromAddress() {
        var params = new URLSearchParams(window.location.search);
        FILTERS.forEach(function (name) {
            var value = params.get(name);
            if (value) {
                $('#pqc-filters').find('[name="' + name + '"]').val(value);
            }
        });
    }

    function initTable() {
        var $table = $('#pqc-table');
        if ($table.length === 0) {
            return null;
        }
        // Every column says how it is shown, so nothing reaches a cell as markup (FE-2).
        function escaped(value, type) {
            return type === 'display' ? escapeHtml(value) : value;
        }

        var table = $table.DataTable({
            serverSide: true,
            processing: true,
            deferRender: true,
            searchDelay: 400,
            pageLength: 25,
            lengthMenu: [10, 25, 50, 100],
            order: [[5, 'asc']],
            columns: [
                {data: 'holder', orderable: false, searchable: false, defaultContent: '', render: function (value, type, row) {
                    if (type !== 'display') {
                        return value;
                    }
                    var href = row.holderType === 'server' ? CertAlert.url('/servers/') + row.holderId : CertAlert.url('/users/') + row.holderId;
                    return row.holderId ? '<a href="' + href + '">' + escapeHtml(value) + '</a>' : escapeHtml(value);
                }},
                {data: 'subjectDn', name: 'subjectDn', searchable: true, defaultContent: '', render: function (value, type) {
                    return type === 'display' ? '<span class="small">' + escapeHtml(value) + '</span>' : value;
                }},
                {data: 'pqcReadiness', name: 'pqcReadiness', searchable: false, defaultContent: '', render: function (value, type, row) {
                    return type === 'display'
                        ? '<span class="' + escapeHtml(row.readinessStyle) + '">' + escapeHtml(row.readinessLabel) + '</span>'
                        : value;
                }},
                {data: 'pqcKey', name: 'pqcKey', searchable: true, defaultContent: '', className: 'mono small', render: escaped},
                {data: 'pqcSignature', name: 'pqcSignature', searchable: true, defaultContent: '', className: 'mono small', render: escaped},
                {data: 'pqcMigrateBy', name: 'pqcMigrateBy', searchable: false, defaultContent: '', className: 'text-nowrap', render: escaped},
                {data: 'notAfter', name: 'notAfter', searchable: false, defaultContent: '', className: 'text-nowrap', render: function (value, type) {
                    return type === 'display' && value ? escapeHtml(String(value).substring(0, 10)) : value;
                }},
                {data: 'pqcReason', orderable: false, searchable: false, defaultContent: '', className: 'small pqc-why', render: function (value, type) {
                    return type === 'display' ? escapeHtml(value) : value;
                }}
            ],
            ajax: {
                url: CertAlert.url('/api/v1/datatables/pqc/certificates?') + query(readFilters()),
                type: 'POST',
                headers: csrfHeaders(),
                contentType: 'application/json',
                data: function (request) {
                    return JSON.stringify(request);
                },
                error: function (xhr) {
                    if (window.CertAlert.handleUnauthorized(xhr)) {
                        return;
                    }
                    window.console && console.error('Table request failed', xhr.status, xhr.responseText);
                }
            },
            language: {
                processing: 'Loading…',
                emptyTable: 'No certificate matches these filters',
                zeroRecords: 'No certificate matches these filters',
                search: '',
                searchPlaceholder: 'Search subject, key, signature',
                lengthMenu: '_MENU_ per page'
            }
        });
        // The search box and the page-length select need names a screen reader can read.
        $table.closest('.card').find('.dt-search input').attr('aria-label', 'Search the certificates');
        $table.closest('.card').find('.dt-length select').attr('aria-label', 'Certificates per page');
        return table;
    }

    function reload(table) {
        var filters = readFilters();
        // The export buttons export what the table shows.
        $('.pqc-export-form').each(function () {
            var $form = $(this);
            $form.find('input.pqc-filter-copy').remove();
            Object.keys(filters).forEach(function (key) {
                $('<input type="hidden" class="pqc-filter-copy">').attr('name', key).val(filters[key]).appendTo($form);
            });
        });
        if (table) {
            table.ajax.url(CertAlert.url('/api/v1/datatables/pqc/certificates?') + query(filters)).load();
        }
    }

    function initPolicyForm() {
        var $form = $('#pqc-policy-form');
        if ($form.length === 0) {
            return;
        }
        var $status = $('#pqc-policy-status');
        var current = $form.data('framework');

        function wait(run) {
            if (!run || !run.statusUrl) {
                window.location.reload();
                return;
            }
            $status.text('Saved. Classifying every certificate under the new policy…');
            // As long as any job is waited for (CertAlert.JOB_WAIT); the page then shows what
            // has been classified so far.
            var giveUpAt = Date.now() + (window.CertAlert.JOB_WAIT || 2 * 60 * 60 * 1000);
            (function ask(delay) {
                $.getJSON(CertAlert.url(run.statusUrl)).done(function (state) {
                    if (!state.finished && Date.now() < giveUpAt) {
                        window.setTimeout(function () { ask(Math.min(delay * 1.5, 5000)); }, delay);
                        return;
                    }
                    window.location.reload();
                }).fail(function () {
                    window.location.reload();
                });
            })(1000);
        }

        function failed(xhr) {
            if (window.CertAlert.handleUnauthorized(xhr)) {
                return;
            }
            var detail = (xhr.responseJSON && (xhr.responseJSON.detail || xhr.responseJSON.title)) || xhr.statusText;
            $status.text('Not saved: ' + detail);
        }

        $form.on('submit', function (event) {
            event.preventDefault();
            var framework = $('#pqc-policy-framework').val();
            var overrides = {};
            // Dates belong to the framework they were shown for; choosing another starts it
            // at its published dates.
            if (framework === current) {
                $form.find('.pqc-date').each(function () {
                    var value = $(this).val();
                    if (value && value !== String($(this).data('published'))) {
                        overrides[$(this).data('milestone')] = value;
                    }
                });
            }
            $status.text('Saving…');
            $.ajax({
                url: CertAlert.url('/api/v1/admin/pqc/policy'),
                method: 'PUT',
                contentType: 'application/json',
                data: JSON.stringify({framework: framework, overrides: overrides})
            }).done(function (response) {
                wait(response.reclassification);
            }).fail(failed);
        });

        $('#pqc-policy-reset').on('click', function () {
            $status.text('Resetting…');
            $.ajax({url: CertAlert.url('/api/v1/admin/pqc/policy'), method: 'DELETE'})
                .done(function (response) {
                    wait(response.reclassification);
                }).fail(failed);
        });

        $('#pqc-policy-framework').on('change', function () {
            var same = $(this).val() === current;
            $('#pqc-policy-dates').prop('disabled', !same).toggleClass('opacity-50', !same);
        });
    }

    $(function () {
        if ($('#pqc-page').length === 0) {
            return;
        }
        fromAddress();
        var table = initTable();
        var chips = window.CertAlert.FilterPanel
            ? window.CertAlert.FilterPanel.attach({
                panel: document.getElementById('pqc-filter-panel'),
                chips: document.getElementById('pqc-applied-filters'),
                count: document.getElementById('pqc-filter-count'),
                toggle: document.getElementById('pqc-filters-toggle'),
                extra: function () {
                    return entityChips(table);
                }
            })
            : {render: function () {}};
        reload(null);
        $('#pqc-filters').on('change', 'select, input', function () {
            reload(table);
        }).on('submit', function (event) {
            // Enter in a field: the filters apply as they change, so there is nothing to send.
            event.preventDefault();
            reload(table);
        });
        $('#pqc-filter-clear').on('click', function () {
            $('#pqc-filters').find('input, select').val('');
            if (window.history && window.history.replaceState) {
                window.history.replaceState(null, '', window.location.pathname + '#pqc-certificates');
            }
            chips.render();
            reload(table);
        });
        initPolicyForm();
    });
})(window, jQuery);
