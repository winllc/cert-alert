/* The people search table. */
(function ($) {
    'use strict';

    $(function () {
        var certState = document.getElementById('cert-state');
        var showExpired = document.getElementById('show-expired');
        var withinDays = document.getElementById('within-days');
        var latestFrom = document.getElementById('latest-from');
        var latestTo = document.getElementById('latest-to');
        var pocName = document.getElementById('poc-name');
        var riskFilter = document.getElementById('risk-filter');
        // Arriving from the metrics page with a kind of risk already chosen.
        var wantedRisk = new URLSearchParams(window.location.search).get('risk');
        // Absent where risk analysis is not licensed.
        if (wantedRisk && riskFilter) {
            riskFilter.value = wantedRisk;
        }
        var chips = CertAlert.FilterPanel.attach({
            panel: document.getElementById('filter-panel'),
            chips: document.getElementById('applied-filters'),
            count: document.getElementById('filter-count'),
            toggle: document.getElementById('filters-toggle')
        });

        function readFilters() {
            var filters = {};
            switch (certState.value) {
                case 'expired':
                    filters.expired = 'true';
                    break;
                case 'not-expired':
                    filters.expired = 'false';
                    break;
                case 'expiring-soon':
                    filters.certificateStatus = 'EXPIRING_SOON';
                    break;
                case 'valid':
                    filters.certificateStatus = 'VALID';
                    break;
                case 'none':
                    filters.hasCertificates = 'false';
                    break;
                default:
                    break;
            }
            // Asking for expired entries outright overrides hiding them.
            var askedForExpired = certState.value === 'expired';
            showExpired.disabled = askedForExpired;
            if (!showExpired.checked && !askedForExpired) {
                filters.hideExpired = 'true';
            }
            var days = withinDays.value.trim();
            if (days) {
                filters.expiringWithinDays = days;
            }
            if (latestFrom.value) {
                filters.latestExpiryFrom = latestFrom.value;
            }
            if (latestTo.value) {
                filters.latestExpiryTo = latestTo.value;
            }
            var poc = pocName.value.trim();
            if (poc) {
                filters.poc = poc;
            }
            if (riskFilter && riskFilter.value) {
                filters.risk = riskFilter.value;
            }
            var project = ProjectFilter.selected();
            if (project) {
                filters.projectId = project;
            }
            return filters;
        }

        // Filled from the projects endpoint, so the filter re-applies once it arrives:
        // arriving with ?projectId= in the URL beats the list of projects to the page.
        var projectFilter = ProjectFilter.attach(function () {
            CertAlert.reload(table, readFilters());
            chips.render();
        });

        var table = CertAlert.initTable({
            selector: '#users-table',
            endpoint: CertAlert.url('/api/v1/datatables/users'),
            statsUrl: CertAlert.url('/api/v1/stats/users'),
            readFilters: readFilters,
            filterInputs: [certState, showExpired, withinDays, latestFrom, latestTo, pocName, riskFilter, projectFilter],
            // Soonest to expire first, which is the order the work is in. Column 10 is
            // earliestExpiry. Somebody with no certificate has no expiry at all, and where
            // a NULL sorts is settled in application.yml rather than left to the database,
            // so they come last here and not at the top.
            order: [[10, 'asc']],
            detailUrl: function (row) {
                return CertAlert.url('/api/v1/users/') + row.id + '/certificates';
            },
            detailSuffix: AuditTrail.placeholder('users'),
            onDetailShown: function (row, $childRow) {
                AuditTrail.attach($childRow);
            },
            entryFields: [
                ['DN', 'dn'],
                ['Title', 'title'],
                ['Employee type', 'employeeType'],
                ['Country', 'countryOfAffiliation'],
                ['Admin org', 'adminOrganization'],
                ['Telephone', 'telephoneNumber'],
                ['IC networks', 'icNetworks']
            ],
            onFiltersApplied: function () {
                chips.render();
            },
            searchInput: document.getElementById('table-search'),
            // The few columns people scan; the rest are in the Columns menu.
            columnChooser: document.getElementById('column-chooser'),
            chooserId: 'users',
            columns: [
                {data: 'id', orderable: false, searchable: false, className: 'expand',
                    render: function () { return CertAlert.expandButton(); }},
                // The name is the way through to the page about this person.
                {data: 'displayName', render: function (value, type, row) {
                    if (type !== 'display') { return value; }
                    var name = value || row.commonName || row.uid;
                    if (!name) { return CertAlert.text(null); }
                    return '<a class="fw-medium" href="' + CertAlert.url('/users/') + row.id + '">'
                        + CertAlert.escapeHtml(name) + '</a>';
                }},
                {data: 'uid', className: 'mono', visible: false, render: renderText},
                // The link hands this person's id to the servers table, which resolves it
                // to every value a serverPOC could name them by.
                {data: 'email', render: function (value, type, row) {
                    if (type !== 'display') { return value; }
                    var label = row.displayName || row.commonName || row.uid || '';
                    var link = ' <a class="text-decoration-none ms-1" href="' + CertAlert.url('/servers?pocUserId=') + row.id
                        + '&pocName=' + encodeURIComponent(label)
                        + '" title="Servers this person is the contact for">'
                        + CertAlert.icon('link') + '</a>';
                    return (value ? CertAlert.escapeHtml(value) : CertAlert.text(null)) + link;
                }},
                // Hidden by default, not dropped: still searchable, shown in the expanded
                // row, and one switch away in the Columns menu.
                {data: 'title', visible: false},
                {data: 'employeeType', visible: false},
                {data: 'dutyOrganization', render: renderText},
                {data: 'countryOfAffiliation', visible: false},
                {data: 'certificateCount', searchable: false, className: 'mono text-center'},
                {data: 'certificateStatus', searchable: false, render: function (value, type) {
                    return type === 'display' ? CertAlert.statusBadge(value) : value;
                }},
                {data: 'earliestExpiry', searchable: false, render: function (value, type) {
                    return type === 'display' ? CertAlert.expiryCell(value) : value;
                }},
                // The day the last of them runs out; the same as Expires where there is one.
                {data: 'latestExpiry', searchable: false, visible: false, render: function (value, type) {
                    return type === 'display' ? CertAlert.expiryCell(value) : value;
                }},
                {data: 'lastSyncedAt', searchable: false, visible: false, render: function (value, type) {
                    return type === 'display' ? CertAlert.text(CertAlert.formatDate(value)) : value;
                }},
                // Kept as a column so it stays searchable, but not shown: a DN is long and
                // nobody scans one. It appears in the expanded row instead.
                {data: 'dn', visible: false}
            ]
        });

        function renderText(value, type) {
            return type === 'display' ? CertAlert.text(value) : value;
        }
    });
})(jQuery);
