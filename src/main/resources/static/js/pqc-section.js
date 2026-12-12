/*
 * The post-quantum TLS test, from a server's page.
 *
 * A POST, carrying the CSRF token as every request here does: it makes the application connect
 * to the server. The result is kept, so once it is back the page is drawn again with it at the
 * top of the history rather than rendered twice, here and there.
 */
(function (window, $) {
    'use strict';

    function run($box) {
        var id = $box.data('server-id');
        var port = parseInt($box.find('.pqc-test-port').val(), 10);
        var $button = $box.find('.pqc-test-run');
        var $status = $box.find('.pqc-test-status');
        $button.prop('disabled', true);
        $status.html('<span class="text-secondary">Testing… this takes a few seconds.</span>');

        $.ajax({
            url: CertAlert.url('/api/v1/servers/') + id + '/pqc-test' + (port ? '?port=' + port : ''),
            method: 'POST'
        }).done(function (result) {
            $status.text('Done: ' + (result.summary || result.outcomeLabel) + '. Reloading…');
            window.location.hash = 'pqc-endpoint';
            window.location.reload();
        }).fail(function (xhr) {
            if (window.CertAlert && window.CertAlert.handleUnauthorized(xhr)) {
                return;
            }
            var detail = (xhr.responseJSON && (xhr.responseJSON.detail || xhr.responseJSON.title)) || xhr.statusText;
            $status.html('<div class="alert alert-danger mb-0"></div>');
            $status.find('.alert').text(detail);
        }).always(function () {
            $button.prop('disabled', false);
        });
    }

    $(function () {
        $('.pqc-test').each(function () {
            var $box = $(this);
            $box.on('click', '.pqc-test-run', function () {
                run($box);
            });
            $box.on('keydown', '.pqc-test-port', function (event) {
                if (event.key === 'Enter') {
                    event.preventDefault();
                    run($box);
                }
            });
        });
    });
})(window, jQuery);
