/*
 * Administration -> Audit log.
 *
 * The log is paged and filtered server side (/api/v1/admin/audit/events): this script only
 * reads the filter form into a query string, renders a page, and opens one event in full.
 * An export posts the same fields as a form, so it is exactly what is on screen, without
 * the paging. Verification, the delivery panel and the API tokens are small calls
 * of their own. Every request carries the CSRF token (set up in directory-table.js).
 */
(function (window, $) {
    'use strict';

    var API = CertAlert.url('/api/v1/admin/audit');
    var PAGE_SIZE = 25;
    var page = 0;
    var lastPage = true;
    // The seq each page starts below, so the next page is read by seq's index rather than by
    // skipping every event ahead of it (AUD-6). pageStarts[0] is the newest end: nothing.
    var pageStarts = [null];
    // A text search reads every event in its window, so the server wants one (a From date, at
    // most 92 days before To): a From date this many days back is filled in when there is none.
    var TEXT_DEFAULT_DAYS = 30;

    function firstPage() {
        page = 0;
        pageStarts = [null];
    }

    var SEVERITY_BADGE = {
        info: 'bg-secondary-lt',
        notice: 'bg-blue-lt',
        warning: 'bg-yellow-lt',
        alert: 'bg-red-lt'
    };
    var OUTCOME_BADGE = {
        success: 'bg-green-lt',
        failure: 'bg-red-lt',
        denied: 'bg-orange-lt'
    };

    function esc(value) {
        return CertAlert.escapeHtml(value === null || value === undefined ? '' : String(value));
    }

    /** Local time for reading; UTC in the title for comparing with anything else. */
    function when(iso) {
        if (!iso) {
            return '';
        }
        var date = new Date(iso);
        if (isNaN(date.getTime())) {
            return esc(iso);
        }
        return '<span title="' + esc(date.toISOString()) + '">' + esc(date.toLocaleString()) + '</span>';
    }

    function filterQuery() {
        var params = new URLSearchParams();
        $('#audit-filters').serializeArray().forEach(function (field) {
            if (field.value && field.value.trim() !== '') {
                params.append(field.name, field.value.trim());
            }
        });
        return params;
    }

    function actorOf(row) {
        var name = row.actorName || row.actorId || row.actorType || '';
        var title = (row.actorType || '') + (row.actorId ? ': ' + row.actorId : '');
        return '<span title="' + esc(title) + '">' + esc(name) + '</span>';
    }

    function targetOf(row) {
        if (!row.targetType && !row.targetId && !row.targetName) {
            return '<span class="text-secondary">&ndash;</span>';
        }
        var label = row.targetName || row.targetId || '';
        return '<span class="text-secondary small">' + esc(row.targetType || '') + '</span> '
            + '<span title="' + esc(row.targetId || '') + '">' + esc(label) + '</span>';
    }

    /** The page being fetched: an answer to any other is out of date when it arrives (FE-5). */
    var loading = null;

    function load() {
        var params = filterQuery();
        params.set('page', page);
        params.set('size', PAGE_SIZE);
        if (pageStarts[page] != null) {
            params.set('before', pageStarts[page]);
        }
        if (loading) {
            loading.abort();
        }
        var request = loading = $.getJSON(API + '/events?' + params.toString());
        request
            .done(function (result) {
                if (request !== loading) {
                    return;
                }
                lastPage = result.last;
                if (!result.last && result.content.length) {
                    pageStarts[page + 1] = result.content[result.content.length - 1].seq;
                }
                var rows = result.content.map(function (row) {
                    // The time opens the event: a button, so the keyboard reaches it (FE-11); the
                    // rest of the row still answers a click.
                    return '<tr class="audit-row" data-seq="' + esc(row.seq) + '" style="cursor:pointer">'
                        + '<td class="mono audit-when"><button type="button" class="btn btn-link p-0 mono audit-open"'
                        + ' data-seq="' + esc(row.seq) + '">' + when(row.time)
                        + '<span class="visually-hidden">: event ' + esc(row.seq) + ', details</span></button></td>'
                        + '<td><span class="badge ' + (SEVERITY_BADGE[row.severity] || 'bg-secondary-lt') + '">'
                        + esc(row.severity) + '</span></td>'
                        + '<td class="mono">' + esc(row.action) + '</td>'
                        + '<td><span class="badge ' + (OUTCOME_BADGE[row.outcome] || 'bg-secondary-lt') + '">'
                        + esc(row.outcome) + '</span></td>'
                        + '<td>' + actorOf(row) + '</td>'
                        + '<td>' + targetOf(row) + '</td>'
                        + '<td class="mono">' + esc(row.sourceIp || '') + '</td>'
                        + '</tr>';
                });
                $('#audit-log tbody').html(rows.length ? rows.join('')
                    : '<tr><td colspan="7" class="text-secondary">No events match. Take a filter off above, or press Clear in Filters.</td></tr>');
                var first = result.totalElements === 0 ? 0 : page * PAGE_SIZE + 1;
                var last = page * PAGE_SIZE + result.content.length;
                $('#audit-page-info').text(first.toLocaleString() + '–' + last.toLocaleString() + ' of '
                    + result.totalElements.toLocaleString());
                // Said to assistive technology as well as shown: a grey link is still a link.
                $('#audit-prev').attr('aria-disabled', String(page === 0)).parent().toggleClass('disabled', page === 0);
                $('#audit-next').attr('aria-disabled', String(lastPage))
                    .parent().toggleClass('disabled', lastPage);
            })
            .fail(function (xhr) {
                if (request !== loading || xhr.statusText === 'abort') {
                    return;
                }
                if (xhr.status === 400) {
                    var problem = xhr.responseJSON || {};
                    $('#audit-log tbody').html('<tr><td colspan="7" class="text-danger">'
                        + esc(problem.detail || problem.message || 'The filter could not be used') + '</td></tr>');
                    $('#audit-page-info').text('');
                    return;
                }
                CertAlert.handleUnauthorized(xhr);
            });
    }

    /**
     * Downloads the export as a form POST carrying the CSRF token: it writes to the trail, so
     * it is not a link another site could send an administrator to (WEB-11). The fields are
     * the filter on screen, so the export is exactly what is shown.
     */
    function exportAs(format) {
        var params = filterQuery();
        params.set('format', format);
        var form = document.createElement('form');
        form.method = 'post';
        form.action = API + '/export';
        form.hidden = true;
        var token = $('meta[name="_csrf"]').attr('content');
        if (token) {
            params.set('_csrf', token);
        }
        params.forEach(function (value, name) {
            var input = document.createElement('input');
            input.type = 'hidden';
            input.name = name;
            input.value = value;
            form.appendChild(input);
        });
        document.body.appendChild(form);
        form.submit();
        form.remove();
    }

    function showDetail(seq) {
        $.getJSON(API + '/events/' + encodeURIComponent(seq))
            .done(function (detail) {
                var event = detail.event;
                var fields = [
                    ['seq', detail.seq], ['id', event.id], ['time (UTC)', event.time],
                    ['category', event.category], ['action', event.action], ['outcome', event.outcome],
                    ['severity', event.severity],
                    ['actor', [event.actor.type, event.actor.id, event.actor.name].filter(Boolean).join(' / ')],
                    ['roles', (event.actor.roles || []).join(', ')],
                    ['source', event.source ? [event.source.ip, event.source.userAgent].filter(Boolean).join(' / ') : ''],
                    ['target', event.target ? [event.target.type, event.target.id, event.target.name].filter(Boolean).join(' / ') : ''],
                    ['reason', event.reason], ['request', event.requestId], ['session', event.session],
                    ['product', event.product + ' ' + event.version], ['host', event.host],
                    ['installation', event.installationId], ['prevHash', event.prevHash], ['hash', detail.hash]
                ];
                $('#audit-detail-title').text('Event ' + detail.seq + ': ' + event.action);
                $('#audit-detail-fields').html(fields.map(function (field) {
                    return '<dt class="col-3">' + esc(field[0]) + '</dt><dd class="col-9 mono small text-break">'
                        + esc(field[1] === null || field[1] === undefined ? '' : field[1]) + '</dd>';
                }).join(''));
                $('#audit-detail-json').text(detail.formatted);
                (window.bootstrap || window.tabler).Modal.getOrCreateInstance(document.getElementById('audit-detail')).show();
            })
            .fail(function (xhr) {
                CertAlert.handleUnauthorized(xhr);
            });
    }

    /**
     * What an output has still to deliver. Stdout and the file have nothing waiting - each
     * replica writes them as its events commit - and the server sends no number for them.
     */
    function backlog(output) {
        if (!output.enabled) {
            return '';
        }
        if (output.backlog === null || output.backlog === undefined) {
            return '<span class="text-secondary" title="Written as each event commits, by the replica that '
                + 'commits it: nothing waits">n/a</span>';
        }
        return esc(output.backlog);
    }

    function loadDelivery() {
        $.getJSON(API + '/delivery')
            .done(function (status) {
                $('#audit-head').text('Head seq ' + status.head.toLocaleString());
                $('#audit-retention').text(status.retention);
                $('#audit-delivery tbody').html(status.outputs.map(function (output) {
                    var state = !output.enabled ? '<span class="badge bg-secondary-lt">off</span>'
                        : output.failing ? '<span class="badge bg-red-lt">failing</span>'
                            : '<span class="badge bg-green-lt">on</span>';
                    return '<tr><td>' + esc(output.output) + '</td><td>' + state + '</td>'
                        + '<td>' + (output.enabled && output.lastSeq ? 'seq ' + esc(output.lastSeq) + ' · ' + when(output.deliveredAt) : '') + '</td>'
                        + '<td>' + backlog(output) + '</td>'
                        + '<td class="small text-break">' + (output.lastError ? esc(output.lastError) + ' · ' + when(output.lastErrorAt) : '') + '</td></tr>';
                }).join(''));
            })
            .fail(function (xhr) {
                CertAlert.handleUnauthorized(xhr);
            });
    }

    function verify() {
        var button = $('#audit-verify').prop('disabled', true);
        $('#audit-verify-result').html('<span class="text-secondary">Verifying&hellip;</span>');
        $.ajax({url: API + '/verify', method: 'POST'})
            .done(function (result) {
                var css = result.intact ? 'alert-success' : 'alert-danger';
                $('#audit-verify-result').html('<div class="alert ' + css + ' mb-0">' + esc(result.summary) + '</div>');
                load();
            })
            .fail(function (xhr) {
                if (!CertAlert.handleUnauthorized(xhr)) {
                    // 503: one is running already, and the server says so.
                    var said = xhr.status === 503 && xhr.responseJSON && xhr.responseJSON.detail;
                    $('#audit-verify-result').html('<div class="alert ' + (said ? 'alert-warning' : 'alert-danger')
                        + ' mb-0">' + esc(said || 'Verification could not run.') + '</div>');
                }
            })
            .always(function () {
                button.prop('disabled', false);
            });
    }

    function loadTokens() {
        $.getJSON(API + '/tokens')
            .done(function (tokens) {
                $('#audit-tokens tbody').html(tokens.length ? tokens.map(function (token) {
                    var status = token.revokedAt
                        ? '<span class="badge bg-secondary-lt" title="' + esc(token.revokedBy) + '">revoked</span>'
                        : '<span class="badge bg-green-lt">active</span>';
                    var revoke = token.revokedAt ? ''
                        : '<button type="button" class="btn btn-sm btn-outline-danger audit-token-revoke" data-id="'
                        + esc(token.id) + '">Revoke</button>';
                    return '<tr><td>' + esc(token.name) + '</td><td class="mono">' + esc(token.prefix) + '&hellip;</td>'
                        + '<td>' + when(token.createdAt) + ' <span class="text-secondary small">' + esc(token.createdBy) + '</span></td>'
                        + '<td>' + (token.lastUsedAt ? when(token.lastUsedAt) : '<span class="text-secondary">never</span>') + '</td>'
                        + '<td>' + status + '</td><td class="text-end">' + revoke + '</td></tr>';
                }).join('') : '<tr><td colspan="6" class="text-secondary">No tokens yet.'
                    + ($('#audit-token-new').length ? ' Press New token to make one for a SIEM to collect with.' : '')
                    + '</td></tr>');
            })
            .fail(function (xhr) {
                CertAlert.handleUnauthorized(xhr);
            });
    }

    function sayTokenError(xhr) {
        if (!CertAlert.handleUnauthorized(xhr)) {
            var body = xhr.responseJSON || {};
            $('#audit-token-message').text(body.detail || 'That did not work.');
        }
    }

    $(function () {
        if (!document.getElementById('audit-log')) {
            return;
        }
        var form = document.getElementById('audit-filters');
        // What is applied, as chips, drawn when the filters are applied. The text search
        // sits in the bar outside the panel (form="audit-filters") and is its own box.
        var chips = CertAlert.FilterPanel.attach({
            panel: document.getElementById('filter-panel'),
            chips: document.getElementById('applied-filters'),
            count: document.getElementById('filter-count'),
            toggle: document.getElementById('filters-toggle'),
            controls: function () {
                return Array.prototype.filter.call(form.elements, function (element) {
                    return element.tagName === 'INPUT' || element.tagName === 'SELECT';
                });
            },
            live: false,
            apply: function () {
                $(form).trigger('submit');
            }
        });
        $('#audit-filters').on('submit', function (event) {
            event.preventDefault();
            firstPage();
            chips.render();
            load();
        }).on('reset', function () {
            window.setTimeout(function () {
                firstPage();
                chips.render();
                load();
            }, 0);
        });
        var searchTimer = null;
        $('#f-q').on('input', function () {
            window.clearTimeout(searchTimer);
            searchTimer = window.setTimeout(function () {
                var from = document.getElementById('f-from');
                if (document.getElementById('f-q').value.trim() !== '' && from && !from.value) {
                    var since = new Date(Date.now() - TEXT_DEFAULT_DAYS * 86400000);
                    from.value = since.toISOString().slice(0, 10);
                    chips.render();
                }
                firstPage();
                load();
            }, 400);
        });
        $('#audit-prev').on('click', function (event) {
            event.preventDefault();
            if (page > 0) {
                page--;
                load();
            }
        });
        $('#audit-next').on('click', function (event) {
            event.preventDefault();
            if (!lastPage) {
                page++;
                load();
            }
        });
        $('#audit-log').on('click', 'tr.audit-row', function () {
            showDetail(this.getAttribute('data-seq'));
        });
        $('#audit-export-csv').on('click', function (event) {
            event.preventDefault();
            exportAs('csv');
        });
        $('#audit-export-ndjson').on('click', function (event) {
            event.preventDefault();
            exportAs('ndjson');
        });
        $('#audit-verify').on('click', verify);
        $('#audit-token-form').on('submit', function (event) {
            event.preventDefault();
            // One token per press: a second would replace the secret shown before it was
            // seen, and stay active (FE-7).
            var sent = CertAlert.whileSending($(this).find('[type=submit]'), function () {
                return $.ajax({
                    url: API + '/tokens',
                    method: 'POST',
                    contentType: 'application/json',
                    data: JSON.stringify({name: $('#audit-token-name').val()})
                });
            });
            if (!sent) {
                return;
            }
            $('#audit-token-message').text('');
            sent.done(function (created) {
                $('#audit-token-secret').val(created.secret);
                $('#audit-token-created').removeClass('d-none');
                // A new secret, not yet copied, whatever the button said of the last one.
                $('#audit-token-copy').text('Copy');
                $('#audit-token-name').val('');
                loadTokens();
                load();
            }).fail(sayTokenError);
        });
        $('#audit-token-copy').on('click', function () {
            CertAlert.copyField(document.getElementById('audit-token-secret'), this);
        });
        $('#audit-tokens').on('click', '.audit-token-revoke', function () {
            var id = this.getAttribute('data-id');
            if (!window.confirm('Revoke this token? Anything using it stops working at once.')) {
                return;
            }
            $.ajax({url: API + '/tokens/' + encodeURIComponent(id), method: 'DELETE'})
                .done(function () {
                    loadTokens();
                    load();
                })
                .fail(sayTokenError);
        });
        load();
        loadDelivery();
        loadTokens();
    });
})(window, jQuery);
