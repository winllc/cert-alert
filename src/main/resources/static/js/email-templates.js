/*
 * Administration -> Email templates: the round-up's templates, where each comes from, an
 * editor, a preview and the history.
 *
 * The preview is rendered on the server, in the same sandbox the round-up uses, and shown in
 * a frame that is allowed nothing - no scripts, no forms, no navigation. A draft is only ever
 * sent to be previewed or saved; nothing is kept in the browser. Every request carries the
 * CSRF token (set up in directory-table.js).
 */
(function (window, $) {
    'use strict';

    var API = CertAlert.url('/api/v1/admin/email-templates');
    var main = document.getElementById('main-content');
    var canEdit = main.getAttribute('data-can-edit') === 'true';
    var SEARCH_DELAY = 250;

    /** The template open in the editor, as the server last described it. */
    var current = null;
    var searchTimer = null;

    function esc(value) {
        return CertAlert.escapeHtml(value === null || value === undefined ? '' : String(value));
    }

    function when(iso) {
        if (!iso) {
            return '';
        }
        var date = new Date(iso);
        return isNaN(date.getTime()) ? esc(iso)
            : '<time datetime="' + esc(iso) + '">' + esc(date.toLocaleString()) + '</time>';
    }

    /** Edited here is the one to notice; the directory's is worth a tint; the jar's is quiet. */
    function source(part) {
        if (!part) {
            return '<span class="text-secondary">None</span>';
        }
        if (part.source === 'UI') {
            return '<span class="badge bg-blue-lt">' + esc(part.sourceLabel) + '</span>';
        }
        if (part.source === 'DIRECTORY') {
            return '<span class="badge bg-secondary-lt">' + esc(part.sourceLabel) + '</span>';
        }
        return '<span class="status-quiet">' + esc(part.sourceLabel) + '</span>';
    }

    function say(text) {
        $('#template-message').text(text || '');
    }

    function sayFailure(xhr) {
        if (CertAlert.handleUnauthorized(xhr)) {
            return;
        }
        var body = xhr.responseJSON || {};
        if (body.problems && body.problems.length) {
            showProblems(body.problems);
            say('Not saved.');
            return;
        }
        say(body.detail || body.message || 'That did not work.');
    }

    function showProblems(problems) {
        var $box = $('#template-problems');
        if (!problems || !problems.length) {
            $box.addClass('d-none');
            $('#template-problems-list').empty();
            return;
        }
        $('#template-problems-list').html(problems.map(function (problem) {
            return '<li>' + esc(problem) + '</li>';
        }).join(''));
        $box.removeClass('d-none');
        $box[0].focus();
    }

    function send(method, url, body) {
        return $.ajax({
            url: url,
            type: method,
            contentType: 'application/json',
            data: body === undefined ? undefined : JSON.stringify(body)
        });
    }

    // --- The list ------------------------------------------------------------------------

    function loadList(selectId) {
        return $.getJSON(API).done(function (templates) {
            $('#email-templates tbody').html(templates.map(function (template) {
                return '<tr>'
                    + '<td><div class="fw-medium">' + esc(template.label) + '</div>'
                    + '<div class="text-secondary small"><span class="mono">' + esc(template.id) + '</span> &middot; '
                    + esc(template.description) + '</div></td>'
                    + '<td>' + source(template.html) + '</td>'
                    + '<td>' + source(template.text) + '</td>'
                    + '<td>' + (template.edited
                        ? 'Version ' + esc(template.version) + ', ' + esc(template.updatedBy || 'unknown')
                            + '<div class="text-secondary small">' + when(template.updatedAt) + '</div>'
                        : '<span class="text-secondary">Not edited</span>') + '</td>'
                    + '<td class="text-end"><button type="button" class="btn btn-sm template-open" data-id="'
                    + esc(template.id) + '" aria-controls="template-editor">'
                    + (canEdit ? 'Edit' : 'Open') + '<span class="visually-hidden"> ' + esc(template.label) + '</span>'
                    + '</button></td>'
                    + '</tr>';
            }).join(''));
            if (selectId) {
                open(selectId, false);
            }
        }).fail(function (xhr) {
            if (!CertAlert.handleUnauthorized(xhr)) {
                $('#email-templates tbody').html('<tr><td colspan="5" class="text-danger">Could not load the templates.</td></tr>');
            }
        });
    }

    // --- The editor ----------------------------------------------------------------------

    function show(template) {
        current = template;
        $('#editor-title').text(template.label);
        $('#editor-description').text(template.description);
        $('#editor-source').html('HTML: ' + source(template.html)
            + (template.hasText ? ' &middot; Plain text: ' + source(template.text) : ''));
        $('#editor-subject-row').toggleClass('d-none', !template.subject);
        $('#editor-subject').text(template.subject || '');
        $('#template-html').val(template.html.content);
        $('#template-text').val(template.text ? template.text.content : '');
        $('#template-text-group').toggleClass('d-none', !template.hasText);
        $('#preview-message-group').toggleClass('d-none', template.message);
        $('#preview-text-group').toggleClass('d-none', false);
        $('#template-reset').prop('disabled', !template.edited);
        $('#template-note').val('');
        updateSearchLabel();
        showProblems([]);
        $('#template-editor, #template-history').removeClass('d-none');
        loadVersions();
    }

    var opening = null;

    function open(id, focus) {
        // The template last asked for: another that answers later is not shown over it (FE-5).
        var request = opening = $.getJSON(API + '/' + encodeURIComponent(id));
        return request.done(function (template) {
            if (request !== opening) {
                return;
            }
            show(template);
            say('');
            if (focus) {
                document.getElementById('template-html').focus();
            }
        }).fail(sayFailure);
    }

    function draft() {
        var body = {html: $('#template-html').val()};
        if (current && current.hasText) {
            body.text = $('#template-text').val();
        }
        return body;
    }

    function save() {
        var body = draft();
        body.note = $('#template-note').val();
        // Refused, with 409, where another version has been saved since this was loaded:
        // through another replica, or by someone else.
        body.baseVersion = current.latestVersion;
        say('Checking and saving…');
        send('PUT', API + '/' + encodeURIComponent(current.id), body).done(function (template) {
            showProblems([]);
            say('Saved as version ' + template.version + '. The next round-up sends it.');
            loadList();
            show(template);
        }).fail(sayFailure);
    }

    function reset() {
        if (!window.confirm('Take the edit away? The ' + (current.defaultHtml.sourceLabel || 'default').toLowerCase()
                + ' template will be used again. The edit stays in the history.')) {
            return;
        }
        send('DELETE', API + '/' + encodeURIComponent(current.id)).done(function (template) {
            showProblems([]);
            say('Reset: the ' + template.html.sourceLabel.toLowerCase() + ' template is used again.');
            loadList();
            show(template);
        }).fail(sayFailure);
    }

    // --- The preview ---------------------------------------------------------------------

    function previewRequest() {
        var body = draft();
        if (!current.message) {
            body.message = $('#preview-message').val();
        }
        var against = $('#preview-against').val();
        if (against === 'entry') {
            var entry = $('#preview-entry').val();
            if (!entry) {
                return null;
            }
            body.entryId = Number(entry);
        } else {
            body.named = against === 'named';
        }
        return body;
    }

    function preview() {
        var body = previewRequest();
        if (!body) {
            say('Find somebody in the directory to preview against first.');
            document.getElementById('preview-search').focus();
            return;
        }
        say('Rendering…');
        send('POST', API + '/' + encodeURIComponent(current.id) + '/preview', body).done(function (result) {
            showProblems([]);
            say('');
            $('#preview-to').text(result.to || (result.sample ? 'Nobody: this is the sample' : 'Nobody'));
            $('#preview-about').text(result.about || '');
            $('#preview-subject').text(result.subject || '');
            $('#preview-note').text(result.note || '').toggleClass('d-none', !result.note);
            document.getElementById('preview-html').srcdoc = result.html || '';
            $('#preview-text').text(result.text || '');
            $('#preview-text-group').toggleClass('d-none', result.text === null || result.text === undefined);
            $('#template-preview-card').removeClass('d-none');
        }).fail(sayFailure);
    }

    function sendTest() {
        var body = previewRequest();
        if (!body) {
            say('Find somebody in the directory to preview against first.');
            return;
        }
        say('Sending…');
        send('POST', API + '/' + encodeURIComponent(current.id) + '/test', body).done(function (result) {
            say('Sent to ' + result.to + '. It goes through the outbox like any other message.');
        }).fail(sayFailure);
    }

    function updateSearchLabel() {
        if (!current) {
            return;
        }
        var server = current.message ? current.id === 'expiring-server' : $('#preview-message').val() === 'expiring-server';
        $('#preview-search-label').text(server ? 'Find a server' : 'Find a person');
        $('#preview-search').attr('placeholder', server ? 'Name or address' : 'Name, uid or address');
        $('#preview-entry').empty();
        $('#preview-entry-group').addClass('d-none');
    }

    var searching = null;

    function search() {
        var term = $('#preview-search').val().trim();
        window.clearTimeout(searchTimer);
        if (term.length < 2) {
            return;
        }
        var server = current.message ? current.id === 'expiring-server' : $('#preview-message').val() === 'expiring-server';
        searchTimer = window.setTimeout(function () {
            var request = searching = $.getJSON(server ? CertAlert.url('/api/v1/servers/search') : CertAlert.url('/api/v1/users/search'), {q: term});
            request.done(function (found) {
                if (request !== searching) {
                    return;
                }
                $('#preview-entry').html(found.length
                    ? found.map(function (entry) {
                        var label = server
                            ? (entry.commonName || entry.serverUrl || ('Server ' + entry.id))
                            : (entry.displayName || entry.uid || ('Person ' + entry.id))
                                + (entry.email ? ' <' + entry.email + '>' : '');
                        return '<option value="' + esc(entry.id) + '">' + esc(label) + '</option>';
                    }).join('')
                    : '<option value="">Nobody matches</option>');
                $('#preview-entry-group').removeClass('d-none');
            }).fail(function (xhr) {
                CertAlert.handleUnauthorized(xhr);
            });
        }, SEARCH_DELAY);
    }

    // --- The history ---------------------------------------------------------------------

    function loadVersions() {
        $.getJSON(API + '/' + encodeURIComponent(current.id) + '/versions').done(function (versions) {
            var $body = $('#template-versions tbody');
            if (!versions.length) {
                $body.html('<tr><td colspan="6" class="text-secondary">Never edited here.</td></tr>');
                return;
            }
            $body.html(versions.map(function (version) {
                var actions = '';
                if (version.action !== 'RESET') {
                    actions += '<button type="button" class="btn btn-sm version-load" data-version="' + version.version
                        + '">Load into editor<span class="visually-hidden"> version ' + version.version + '</span></button> ';
                    if (canEdit && !version.current) {
                        actions += '<button type="button" class="btn btn-sm version-revert" data-version="' + version.version
                            + '">Revert to this<span class="visually-hidden"> version ' + version.version + '</span></button>';
                    }
                }
                return '<tr>'
                    + '<td>' + esc(version.version) + (version.current ? ' <span class="status-quiet status-valid">Current</span>' : '') + '</td>'
                    + '<td>' + esc(version.actionLabel)
                    + (version.revertedFrom ? ' <span class="text-secondary">(version ' + esc(version.revertedFrom) + ')</span>' : '') + '</td>'
                    + '<td>' + esc(version.createdBy || '') + '</td>'
                    + '<td>' + when(version.createdAt) + '</td>'
                    + '<td>' + esc(version.note || '') + '</td>'
                    + '<td class="text-end">' + actions + '</td>'
                    + '</tr>';
            }).join(''));
        }).fail(function (xhr) {
            CertAlert.handleUnauthorized(xhr);
        });
    }

    function loadVersion(number) {
        $.getJSON(API + '/' + encodeURIComponent(current.id) + '/versions/' + number).done(function (detail) {
            $('#template-html').val(detail.html || '');
            if (current.hasText) {
                $('#template-text').val(detail.text || '');
            }
            showProblems([]);
            say('Version ' + number + ' is in the editor, not saved. Preview it, or save it to use it.');
            document.getElementById('template-html').focus();
        }).fail(sayFailure);
    }

    function revert(number) {
        if (!window.confirm('Put version ' + number + ' back? It is saved as a new version.')) {
            return;
        }
        send('POST', API + '/' + encodeURIComponent(current.id) + '/versions/' + number + '/revert').done(function (template) {
            showProblems([]);
            say('Version ' + number + ' put back, as version ' + template.version + '.');
            loadList();
            show(template);
        }).fail(sayFailure);
    }

    // --- Wiring --------------------------------------------------------------------------

    $(function () {
        loadList('expiring-user');

        $('#email-templates').on('click', '.template-open', function () {
            open($(this).data('id'), true);
        });
        $('#template-preview').on('click', preview);
        $('#template-save').on('click', save);
        $('#template-reset').on('click', reset);
        $('#template-test').on('click', sendTest);
        $('#template-discard').on('click', function () {
            if (current) {
                show(current);
                say('Changes discarded.');
            }
        });
        $('#preview-against').on('change', function () {
            var entry = $(this).val() === 'entry';
            $('#preview-search-group').toggleClass('d-none', !entry);
            if (!entry) {
                $('#preview-entry-group').addClass('d-none');
            }
        });
        $('#preview-message').on('change', updateSearchLabel);
        $('#preview-search').on('input', search);
        $('#template-versions').on('click', '.version-load', function () {
            loadVersion($(this).data('version'));
        });
        $('#template-versions').on('click', '.version-revert', function () {
            revert($(this).data('version'));
        });
    });
})(window, jQuery);
