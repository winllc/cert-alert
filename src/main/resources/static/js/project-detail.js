/*
 * One project: who and what is in it.
 *
 * Both pickers work the same way as the contact picker on a server - type, choose, and the
 * page reloads with the change applied. A project is small enough that a reload is simpler
 * and more obviously correct than patching the badges in place.
 */
(function (window, $) {
    'use strict';

    var SEARCH_DELAY = 250;

    function message(text) {
        $('#project-detail-message').text(text || '');
    }

    var changing = false;

    function change(url, method) {
        // One change at a time: the page reloads with it, and a second press meanwhile
        // would only be refused or repeated (FE-7).
        if (changing) {
            return;
        }
        changing = true;
        $.ajax({url: url, type: method})
            .done(function () {
                window.location.reload();
            })
            .fail(function (xhr) {
                changing = false;
                if (CertAlert.handleUnauthorized(xhr)) {
                    return;
                }
                var detail = xhr.responseJSON && (xhr.responseJSON.detail || xhr.responseJSON.title);
                message(detail || 'That change could not be made.');
            });
    }

    /** Handing the running of the project over, or taking it back. */
    function bindAdminToggles(projectId) {
        $('#project-page').on('click', '.project-toggle-admin', function () {
            var $button = $(this);
            var userId = $button.data('user-id');
            var isAdmin = String($button.data('admin')) === 'true';
            change(CertAlert.url('/api/v1/projects/') + projectId + '/admins/' + userId, isAdmin ? 'DELETE' : 'POST');
        });
    }

    /**
     * @param search  endpoint that takes ?q= and returns rows
     * @param label   what to show for a row
     * @param idOf    the row's id
     * @param kind    what it adds to the project, 'users' or 'servers': where to POST to add it
     */
    function picker($input, $suggestions, projectId, search, label, subtitle, idOf, kind) {
        if ($input.length === 0) {
            return;
        }
        var timer = null;
        var combo = CertAlert.combobox($input, $suggestions);

        $input.on('input', function () {
            var term = $input.val().trim();
            message('');
            window.clearTimeout(timer);
            if (term.length < 2) {
                combo.close();
                return;
            }
            timer = window.setTimeout(function () {
                combo.search(search, {q: term}, function (rows) {
                    if (rows.length === 0) {
                        combo.close();
                        return;
                    }
                    combo.open(rows.map(function (row) {
                        var extra = subtitle(row);
                        return '<button type="button" class="dropdown-item project-suggestion"'
                            + ' data-id="' + CertAlert.escapeHtml(idOf(row)) + '">'
                            + CertAlert.escapeHtml(label(row))
                            + (extra ? '<span class="text-secondary d-block small">'
                                + CertAlert.escapeHtml(extra) + '</span>' : '')
                            + '</button>';
                    }).join(''));
                });
            }, SEARCH_DELAY);
        });

        // Enter on a suggestion clicks it, like the mouse does.
        $suggestions.on('click', '.project-suggestion', function () {
            var id = $(this).data('id');
            combo.close();
            change(CertAlert.url('/api/v1/projects/') + projectId + '/' + kind + '/' + id, 'POST');
        });
    }

    $(function () {
        var page = document.getElementById('project-page');
        if (!page) {
            return;
        }
        var projectId = page.dataset.projectId;

        $('.project-remove-user').on('click', function () {
            change(CertAlert.url('/api/v1/projects/') + projectId + '/users/' + $(this).data('user-id'), 'DELETE');
        });
        $('.project-remove-server').on('click', function () {
            change(CertAlert.url('/api/v1/projects/') + projectId + '/servers/' + $(this).data('server-id'), 'DELETE');
        });
        bindAdminToggles(projectId);

        picker(
            $('#project-user-input'), $('#project-user-suggestions'), projectId,
            CertAlert.url('/api/v1/users/search'),
            function (user) { return user.displayName || user.uid || user.email; },
            function (user) { return [user.email, user.dutyOrganization].filter(Boolean).join(' · '); },
            function (user) { return user.id; },
            'users');

        picker(
            $('#project-server-input'), $('#project-server-suggestions'), projectId,
            CertAlert.url('/api/v1/servers/search'),
            function (server) { return server.commonName; },
            function (server) { return [server.serverUrl, server.dutyOrganization].filter(Boolean).join(' · '); },
            function (server) { return server.id; },
            'servers');
    });
})(window, jQuery);
