// HEDnsExtractor Web App JavaScript

document.addEventListener('DOMContentLoaded', function() {
    // Elements
    const queryForm = document.getElementById('queryForm');
    const targetsInput = document.getElementById('targets');
    const enableVtCheckbox = document.getElementById('enableVt');
    const vtOptionsDiv = document.getElementById('vtOptions');
    const vtApiKeyInput = document.getElementById('vtApiKey');
    const vtScoreInput = document.getElementById('vtScore');
    const regexInput = document.getElementById('regex');
    const submitBtn = document.getElementById('submitBtn');
    const progressCard = document.getElementById('progressCard');
    const scanProgress = document.getElementById('scanProgress');
    const timeRemaining = document.getElementById('timeRemaining');
    const processedCount = document.getElementById('processedCount');
    const totalCount = document.getElementById('totalCount');
    const resultsCard = document.getElementById('resultsCard');
    const resultsContainer = document.getElementById('resultsContainer');
    const loadingSpinner = document.getElementById('loadingSpinner');
    const errorAlert = document.getElementById('errorAlert');
    const errorMessage = document.getElementById('errorMessage');
    const copyBtn = document.getElementById('copyBtn');
    const downloadBtn = document.getElementById('downloadBtn');
    const resizeBtn = document.getElementById('resizeBtn');
    const darkModeToggle = document.getElementById('darkModeToggle');
    const historyList = document.getElementById('historyList');
    const emptyHistory = document.getElementById('emptyHistory');
    const toggleHistoryBtn = document.getElementById('toggleHistoryBtn');
    const clearHistoryBtn = document.getElementById('clearHistoryBtn');
    
    // Domain history elements
    const domainHistoryRegex = document.getElementById('domainHistoryRegex');
    const searchDomainHistoryBtn = document.getElementById('searchDomainHistoryBtn');
    const refreshDomainHistoryBtn = document.getElementById('refreshDomainHistoryBtn');
    const clearDomainHistoryBtn = document.getElementById('clearDomainHistoryBtn');
    const domainHistoryTable = document.getElementById('domainHistoryTable');
    const emptyDomainHistory = document.getElementById('emptyDomainHistory');
    
    // Resolved domains elements
    const resolvedDomainsRegex = document.getElementById('resolvedDomainsRegex');
    const searchResolvedDomainsBtn = document.getElementById('searchResolvedDomainsBtn');
    const refreshResolvedDomainsBtn = document.getElementById('refreshResolvedDomainsBtn');
    const clearResolvedDomainsBtn = document.getElementById('clearResolvedDomainsBtn');
    const resolvedDomainsTable = document.getElementById('resolvedDomainsTable');
    const emptyResolvedDomains = document.getElementById('emptyResolvedDomains');
    
    // TLD Statistics chart removed as requested
    const htmlElement = document.documentElement;

    // Global variables
    let currentResults = null;
    let scanHistory = loadScanHistory();
    let historyVisible = localStorage.getItem('historyVisible') !== 'false';
    let tldChartInstance = null;
    let mapInstance = null;
    let scanStartTime = null;
    let scanInterval = null;
    let totalTargets = 0;
    let processedTargets = 0;
    let isResizable = false;

    // Initialize dark mode
    initDarkMode();
    
    // Initialize history visibility
    updateHistoryVisibility();
    
    // Display scan history
    displayScanHistory();
    
    // Initialize resizable container
    initResizable();
    
    // Load domain history and resolved domains
    loadDomainHistory();
    loadResolvedDomains();
    
    // Domain history event listeners
    searchDomainHistoryBtn.addEventListener('click', function() {
        searchDomainHistory();
    });
    
    refreshDomainHistoryBtn.addEventListener('click', function() {
        loadDomainHistory();
    });
    
    clearDomainHistoryBtn.addEventListener('click', function() {
        if (confirm('Are you sure you want to clear all domain history?')) {
            clearDomainHistory();
        }
    });
    
    // Allow pressing Enter in the domain history regex input
    domainHistoryRegex.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            e.preventDefault();
            searchDomainHistory();
        }
    });
    
    // Resolved domains event listeners
    searchResolvedDomainsBtn.addEventListener('click', function() {
        searchResolvedDomains();
    });
    
    refreshResolvedDomainsBtn.addEventListener('click', function() {
        loadResolvedDomains();
    });
    
    clearResolvedDomainsBtn.addEventListener('click', function() {
        if (confirm('Are you sure you want to clear all resolved domains?')) {
            clearResolvedDomains();
        }
    });
    
    // Allow pressing Enter in the resolved domains regex input
    resolvedDomainsRegex.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            e.preventDefault();
            searchResolvedDomains();
        }
    });
    
    // Toggle resize button
    resizeBtn.addEventListener('click', function() {
        toggleResizable();
    });

    // Toggle dark mode
    darkModeToggle.addEventListener('change', function() {
        if (this.checked) {
            htmlElement.setAttribute('data-bs-theme', 'dark');
            localStorage.setItem('darkMode', 'enabled');
        } else {
            htmlElement.setAttribute('data-bs-theme', 'light');
            localStorage.setItem('darkMode', 'disabled');
        }
    });

    // Toggle history visibility
    toggleHistoryBtn.addEventListener('click', function() {
        historyVisible = !historyVisible;
        localStorage.setItem('historyVisible', historyVisible);
        updateHistoryVisibility();
    });

    // Clear history
    clearHistoryBtn.addEventListener('click', function() {
        if (confirm('Are you sure you want to clear all scan history?')) {
            scanHistory = [];
            localStorage.removeItem('scanHistory');
            displayScanHistory();
        }
    });

    // Toggle VirusTotal options visibility
    enableVtCheckbox.addEventListener('change', function() {
        vtOptionsDiv.style.display = this.checked ? 'block' : 'none';
        if (this.checked) {
            vtApiKeyInput.setAttribute('required', '');
        } else {
            vtApiKeyInput.removeAttribute('required');
        }
    });

    // Form submission
    queryForm.addEventListener('submit', function(e) {
        e.preventDefault();
        
        // Validate form
        if (!targetsInput.value.trim()) {
            showError('Please enter at least one target.');
            return;
        }

        if (enableVtCheckbox.checked && !vtApiKeyInput.value.trim()) {
            showError('VirusTotal API Key is required when VirusTotal filtering is enabled.');
            return;
        }
        
        // No need to get ASN input anymore as it's part of targets

        // Hide any previous errors
        hideError();
        
        // Reset previous results
        if (tldChartInstance) {
            tldChartInstance.destroy();
            tldChartInstance = null;
        }
        
        if (mapInstance) {
            mapInstance.remove();
            mapInstance = null;
        }
        
        // Reset progress tracking
        clearInterval(scanInterval);
        scanStartTime = new Date();
        
        // Show progress card
        progressCard.style.display = 'block';
        
        // Get targets and prepare request data
        const targets = targetsInput.value.trim().split(/[\n,]+/).map(t => t.trim()).filter(t => t);
        totalTargets = targets.length;
        processedTargets = 0;
        
        // Update progress UI
        totalCount.textContent = totalTargets;
        processedCount.textContent = processedTargets;
        scanProgress.style.width = '0%';
        timeRemaining.textContent = 'Calculating...';
        
        // Start progress timer
        scanInterval = setInterval(updateProgress, 1000);
        
        // Show loading spinner
        loadingSpinner.style.display = 'block';
        resultsContainer.innerHTML = '';
        resultsCard.style.display = 'block';
        
        const requestData = {
            targets: targets
        };
        
        // ASN is now part of targets, no need to add it separately
        
        if (enableVtCheckbox.checked) {
            requestData.vt_api_key = vtApiKeyInput.value.trim();
            requestData.vt_score = parseInt(vtScoreInput.value) || 0;
        }
        
        if (regexInput.value.trim()) {
            requestData.regex = regexInput.value.trim();
        }
        
        // Make API request
        fetch('/api/v1/extract', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(requestData)
        })
        .then(response => {
            if (!response.ok) {
                return response.json().then(data => {
                    throw new Error(data.message || 'An error occurred while processing your request.');
                });
            }
            return response.json();
        })
        .then(data => {
            // Hide loading spinner and progress card
            loadingSpinner.style.display = 'none';
            clearInterval(scanInterval);
            progressCard.style.display = 'none';
            
            // Store results
            currentResults = data.data;
            
            // Add to scan history
            addToScanHistory(targets, requestData, currentResults);
            
            // Display results
            displayResults(currentResults);
            
            // TLD Statistics chart removed as requested
        })
        .catch(error => {
            // Hide loading spinner and progress card
            loadingSpinner.style.display = 'none';
            clearInterval(scanInterval);
            progressCard.style.display = 'none';
            
            // Show error
            showError(error.message || 'An error occurred while processing your request.');
        });
    });

    // Display results function
    function displayResults(results) {
        resultsContainer.innerHTML = '';
        
        if (!results || Object.keys(results).length === 0) {
            resultsContainer.innerHTML = '<div class="alert alert-info">No results found.</div>';
            return;
        }
        
        // Create a formatted JSON view
        const jsonPre = document.createElement('pre');
        jsonPre.className = 'json-view';
        jsonPre.textContent = JSON.stringify(results, null, 2);
        resultsContainer.appendChild(jsonPre);
        
        // Also create a more user-friendly view
        const resultsDiv = document.createElement('div');
        resultsDiv.className = 'mt-4 resizable-table';
        
        // Create a table for the results
        const table = document.createElement('table');
        table.className = 'table table-striped table-hover';
        
        // Create table header
        const thead = document.createElement('thead');
        const headerRow = document.createElement('tr');
        ['Domain', 'IP Address', 'PTR Record', 'VT Score'].forEach(header => {
            const th = document.createElement('th');
            th.textContent = header;
            headerRow.appendChild(th);
        });
        thead.appendChild(headerRow);
        table.appendChild(thead);
        
        // Create table body
        const tbody = document.createElement('tbody');
        
        // Convert results to array for sorting
        const resultsArray = Object.entries(results).map(([domain, result]) => {
            return {
                domain: domain,
                ...result
            };
        });
        
        // Sort by VT Score (highest first)
        resultsArray.sort((a, b) => {
            const scoreA = a.VtScore !== undefined ? a.VtScore : 0;
            const scoreB = b.VtScore !== undefined ? b.VtScore : 0;
            return scoreB - scoreA;
        });
        
        // Create table rows
        resultsArray.forEach(result => {
            const row = document.createElement('tr');
            
            // Domain cell
            const domainCell = document.createElement('td');
            domainCell.textContent = result.Domain || result.domain;
            row.appendChild(domainCell);
            
            // IP Address cell
            const ipCell = document.createElement('td');
            ipCell.textContent = result.IPAddr || 'N/A';
            row.appendChild(ipCell);
            
            // PTR Record cell
            const ptrCell = document.createElement('td');
            ptrCell.textContent = result.PTR || 'N/A';
            row.appendChild(ptrCell);
            
            // VT Score cell
            const vtCell = document.createElement('td');
            if (result.VtScore !== undefined) {
                const badge = document.createElement('span');
                badge.className = `badge ${result.VtScore > 0 ? 'bg-danger' : 'bg-success'}`;
                badge.textContent = result.VtScore;
                vtCell.appendChild(badge);
            } else {
                vtCell.textContent = 'N/A';
            }
            row.appendChild(vtCell);
            
            tbody.appendChild(row);
        });
        
        table.appendChild(tbody);
        resultsDiv.appendChild(table);
        resultsContainer.appendChild(resultsDiv);
    }

    // Copy results to clipboard
    copyBtn.addEventListener('click', function() {
        if (!currentResults) return;
        
        const textToCopy = JSON.stringify(currentResults, null, 2);
        navigator.clipboard.writeText(textToCopy)
            .then(() => {
                // Show temporary success message
                const originalText = this.innerHTML;
                this.innerHTML = '<i class="fas fa-check"></i>';
                setTimeout(() => {
                    this.innerHTML = originalText;
                }, 2000);
            })
            .catch(err => {
                console.error('Failed to copy text: ', err);
            });
    });

    // Download button now opens the modal, so we need to handle the confirm button
    const confirmDownloadBtn = document.getElementById('confirmDownloadBtn');
    const includeDomainCheckbox = document.getElementById('includeDomain');
    const includeIPAddrCheckbox = document.getElementById('includeIPAddr');
    const includePTRCheckbox = document.getElementById('includePTR');
    const includeVtScoreCheckbox = document.getElementById('includeVtScore');
    
    // Download results as JSON with selected fields
    confirmDownloadBtn.addEventListener('click', function() {
        if (!currentResults) return;
        
        // Get selected fields
        const includeDomain = includeDomainCheckbox.checked;
        const includeIPAddr = includeIPAddrCheckbox.checked;
        const includePTR = includePTRCheckbox.checked;
        const includeVtScore = includeVtScoreCheckbox.checked;
        
        // Create filtered results
        const filteredResults = {};
        
        for (const domain in currentResults) {
            const result = currentResults[domain];
            const filteredResult = {};
            
            if (includeDomain) {
                filteredResult.Domain = result.Domain;
            }
            
            if (includeIPAddr) {
                filteredResult.IPAddr = result.IPAddr;
            }
            
            if (includePTR) {
                filteredResult.PTR = result.PTR;
            }
            
            if (includeVtScore) {
                filteredResult.VtScore = result.VtScore;
            }
            
            // Only add to filtered results if at least one field is included
            if (Object.keys(filteredResult).length > 0) {
                filteredResults[domain] = filteredResult;
            }
        }
        
        // Create download link
        const dataStr = JSON.stringify(filteredResults, null, 2);
        const dataUri = 'data:application/json;charset=utf-8,'+ encodeURIComponent(dataStr);
        
        const exportFileDefaultName = 'hednsextractor-results.json';
        
        const linkElement = document.createElement('a');
        linkElement.setAttribute('href', dataUri);
        linkElement.setAttribute('download', exportFileDefaultName);
        linkElement.click();
        
        // Close the modal
        const downloadModal = bootstrap.Modal.getInstance(document.getElementById('downloadModal'));
        downloadModal.hide();
    });

    // Error handling functions
    function showError(message) {
        errorMessage.textContent = message;
        errorAlert.style.display = 'block';
    }
    
    function hideError() {
        errorAlert.style.display = 'none';
    }
    
    // Dark mode initialization
    function initDarkMode() {
        const darkMode = localStorage.getItem('darkMode');
        if (darkMode === 'enabled') {
            darkModeToggle.checked = true;
            htmlElement.setAttribute('data-bs-theme', 'dark');
        } else {
            darkModeToggle.checked = false;
            htmlElement.setAttribute('data-bs-theme', 'light');
        }
    }
    
    // Update history visibility
    function updateHistoryVisibility() {
        if (historyVisible) {
            historyList.style.display = 'block';
            toggleHistoryBtn.innerHTML = '<i class="fas fa-eye-slash"></i>';
            toggleHistoryBtn.title = 'Hide history';
        } else {
            historyList.style.display = 'none';
            toggleHistoryBtn.innerHTML = '<i class="fas fa-eye"></i>';
            toggleHistoryBtn.title = 'Show history';
        }
    }
    
    // Load scan history from localStorage
    function loadScanHistory() {
        const history = localStorage.getItem('scanHistory');
        return history ? JSON.parse(history) : [];
    }
    
    // Save scan history to localStorage
    function saveScanHistory() {
        // Keep only the last 20 scans to avoid localStorage limits
        if (scanHistory.length > 20) {
            scanHistory = scanHistory.slice(-20);
        }
        localStorage.setItem('scanHistory', JSON.stringify(scanHistory));
    }
    
    // Add a scan to history
    function addToScanHistory(targets, requestData, results) {
        const scan = {
            id: Date.now(),
            timestamp: new Date().toISOString(),
            targets: targets,
            requestData: requestData,
            results: results
        };
        
        scanHistory.push(scan);
        saveScanHistory();
        displayScanHistory();
    }
    
    // Display scan history
    function displayScanHistory() {
        historyList.innerHTML = '';
        
        if (scanHistory.length === 0) {
            emptyHistory.style.display = 'block';
            return;
        }
        
        emptyHistory.style.display = 'none';
        
        // Display scans in reverse chronological order (newest first)
        scanHistory.slice().reverse().forEach(scan => {
            const historyItem = document.createElement('div');
            historyItem.className = 'history-item';
            historyItem.dataset.id = scan.id;
            
            const timestamp = document.createElement('div');
            timestamp.className = 'timestamp';
            timestamp.textContent = new Date(scan.timestamp).toLocaleString();
            
            const targets = document.createElement('div');
            targets.className = 'targets';
            targets.textContent = scan.targets.join(', ');
            
            const resultCount = document.createElement('div');
            resultCount.className = 'result-count';
            const count = scan.results ? Object.keys(scan.results).length : 0;
            resultCount.innerHTML = `<span class="badge bg-primary">${count} results</span>`;
            
            historyItem.appendChild(timestamp);
            historyItem.appendChild(targets);
            historyItem.appendChild(resultCount);
            
            // Add click event to load this scan's results
            historyItem.addEventListener('click', function() {
                currentResults = scan.results;
                displayResults(currentResults);
                resultsCard.style.display = 'block';
                
                // TLD Statistics chart removed as requested
                
                // Scroll to results
                resultsCard.scrollIntoView({ behavior: 'smooth' });
            });
            
            historyList.appendChild(historyItem);
        });
    }
    
    // Initialize resizable container
    function initResizable() {
        // Use jQuery UI to make the table resizable
        if ($.fn.resizable) {
            $('.resizable-table').resizable({
                handles: 's',
                minHeight: 200,
                maxHeight: 800
            });
        }
    }
    
    // Toggle resizable functionality
    function toggleResizable() {
        isResizable = !isResizable;
        
        if (isResizable) {
            // Enable resizing
            $('.resizable-table').css('resize', 'vertical');
            resizeBtn.innerHTML = '<i class="fas fa-compress"></i>';
            resizeBtn.title = 'Disable resize';
        } else {
            // Disable resizing
            $('.resizable-table').css('resize', 'none');
            resizeBtn.innerHTML = '<i class="fas fa-expand"></i>';
            resizeBtn.title = 'Enable resize';
        }
    }
    
    // Update progress bar and timer
    function updateProgress() {
        // Simulate progress (in a real app, this would be based on actual progress)
        processedTargets++;
        
        if (processedTargets > totalTargets) {
            processedTargets = totalTargets;
        }
        
        // Calculate percentage
        const percentage = Math.round((processedTargets / totalTargets) * 100);
        
        // Update progress bar
        scanProgress.style.width = `${percentage}%`;
        scanProgress.textContent = `${percentage}%`;
        
        // Update processed count
        processedCount.textContent = processedTargets;
        
        // Calculate time remaining
        if (processedTargets > 0) {
            const elapsedTime = (new Date() - scanStartTime) / 1000; // in seconds
            const timePerItem = elapsedTime / processedTargets;
            const remainingItems = totalTargets - processedTargets;
            const remainingTime = remainingItems * timePerItem;
            
            // Format time remaining
            if (remainingTime < 60) {
                timeRemaining.textContent = `${Math.round(remainingTime)} seconds`;
            } else if (remainingTime < 3600) {
                timeRemaining.textContent = `${Math.round(remainingTime / 60)} minutes`;
            } else {
                timeRemaining.textContent = `${Math.round(remainingTime / 3600)} hours`;
            }
        }
        
        // If complete, clear interval
        if (processedTargets >= totalTargets) {
            clearInterval(scanInterval);
        }
    }
    
    // Generate TLD statistics chart
    function generateTldStats(results) {
        if (!results || Object.keys(results).length === 0) return;
        
        // Extract TLDs from domains
        const tlds = {};
        
        for (const domain in results) {
            const tld = domain.split('.').pop();
            if (tld) {
                tlds[tld] = (tlds[tld] || 0) + 1;
            }
        }
        
        // Sort TLDs by count (descending)
        const sortedTlds = Object.entries(tlds)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 10); // Take top 10
        
        // Prepare data for chart
        const labels = sortedTlds.map(item => `.${item[0]}`);
        const data = sortedTlds.map(item => item[1]);
        
        // Generate random colors
        const colors = sortedTlds.map(() => {
            const r = Math.floor(Math.random() * 200);
            const g = Math.floor(Math.random() * 200);
            const b = Math.floor(Math.random() * 200);
            return `rgba(${r}, ${g}, ${b}, 0.7)`;
        });
        
        // Create chart
        if (tldChartInstance) {
            tldChartInstance.destroy();
        }
        
        tldChartInstance = new Chart(tldChart, {
            type: 'bar',
            data: {
                labels: labels,
                datasets: [{
                    label: 'Domain Count by TLD',
                    data: data,
                    backgroundColor: colors,
                    borderColor: colors.map(color => color.replace('0.7', '1')),
                    borderWidth: 1
                }]
            },
            options: {
                responsive: true,
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: {
                            precision: 0
                        }
                    }
                }
            }
        });
    }
    
    // Load domain history from API
    function loadDomainHistory() {
        // Show loading indicator
        domainHistoryTable.innerHTML = '<div class="text-center"><div class="spinner-border text-primary" role="status"><span class="visually-hidden">Loading...</span></div></div>';
        domainHistoryTable.style.display = 'block';
        emptyDomainHistory.style.display = 'none';
        
        // Fetch domain history from API
        fetch('/api/v1/domains/history')
            .then(response => {
                if (!response.ok) {
                    return response.json().then(data => {
                        throw new Error(data.message || 'An error occurred while fetching domain history.');
                    });
                }
                return response.json();
            })
            .then(data => {
                // Update domain count
                const domainCount = data.domain_count || 0;
                document.getElementById('domainHistoryCount').textContent = domainCount;
                
                // Display domain history
                displayDomainHistory(data.data);
            })
            .catch(error => {
                domainHistoryTable.innerHTML = `<div class="alert alert-danger">${error.message}</div>`;
                domainHistoryTable.style.display = 'block';
                emptyDomainHistory.style.display = 'none';
            });
    }
    
    // Search domain history using regex
    function searchDomainHistory() {
        const regex = domainHistoryRegex.value.trim();
        
        if (!regex) {
            // If no regex is provided, load all domains
            loadDomainHistory();
            return;
        }
        
        // Show loading indicator
        domainHistoryTable.innerHTML = '<div class="text-center"><div class="spinner-border text-primary" role="status"><span class="visually-hidden">Loading...</span></div></div>';
        domainHistoryTable.style.display = 'block';
        emptyDomainHistory.style.display = 'none';
        
        // Fetch domain history with regex filter
        fetch('/api/v1/domains/search', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ regex: regex })
        })
            .then(response => {
                if (!response.ok) {
                    return response.json().then(data => {
                        throw new Error(data.message || 'An error occurred while searching domain history.');
                    });
                }
                return response.json();
            })
            .then(data => {
                // Update domain count
                const domainCount = data.domain_count || 0;
                document.getElementById('domainHistoryCount').textContent = domainCount;
                
                displayDomainHistory(data.data);
            })
            .catch(error => {
                domainHistoryTable.innerHTML = `<div class="alert alert-danger">${error.message}</div>`;
                domainHistoryTable.style.display = 'block';
                emptyDomainHistory.style.display = 'none';
            });
    }
    
    // Clear domain history
    function clearDomainHistory() {
        // Show loading indicator
        domainHistoryTable.innerHTML = '<div class="text-center"><div class="spinner-border text-primary" role="status"><span class="visually-hidden">Loading...</span></div></div>';
        domainHistoryTable.style.display = 'block';
        emptyDomainHistory.style.display = 'none';
        
        // Clear domain history via API
        fetch('/api/v1/domains/clear', {
            method: 'POST'
        })
            .then(response => {
                if (!response.ok) {
                    return response.json().then(data => {
                        throw new Error(data.message || 'An error occurred while clearing domain history.');
                    });
                }
                return response.json();
            })
            .then(data => {
                // Reset domain count to 0
                document.getElementById('domainHistoryCount').textContent = '0';
                
                // Show empty message
                domainHistoryTable.style.display = 'none';
                emptyDomainHistory.style.display = 'block';
            })
            .catch(error => {
                domainHistoryTable.innerHTML = `<div class="alert alert-danger">${error.message}</div>`;
                domainHistoryTable.style.display = 'block';
                emptyDomainHistory.style.display = 'none';
            });
    }
    
    // Display domain history
    function displayDomainHistory(domains) {
        if (!domains || domains.length === 0) {
            // Show empty message
            domainHistoryTable.style.display = 'none';
            emptyDomainHistory.style.display = 'block';
            return;
        }
        
        // Hide empty message
        emptyDomainHistory.style.display = 'none';
        
        // Create table
        const table = document.createElement('table');
        table.className = 'table table-striped table-hover';
        
        // Create table header
        const thead = document.createElement('thead');
        const headerRow = document.createElement('tr');
        ['Domain', 'IP Address', 'PTR Record', 'VT Score', 'Timestamp'].forEach(header => {
            const th = document.createElement('th');
            th.textContent = header;
            headerRow.appendChild(th);
        });
        thead.appendChild(headerRow);
        table.appendChild(thead);
        
        // Create table body
        const tbody = document.createElement('tbody');
        
        // Sort domains by timestamp (newest first)
        domains.sort((a, b) => {
            return new Date(b.timestamp) - new Date(a.timestamp);
        });
        
        // Create table rows
        domains.forEach(domain => {
            const row = document.createElement('tr');
            
            // Domain cell
            const domainCell = document.createElement('td');
            domainCell.textContent = domain.domain;
            row.appendChild(domainCell);
            
            // IP Address cell
            const ipCell = document.createElement('td');
            ipCell.textContent = domain.ip_addr || 'N/A';
            row.appendChild(ipCell);
            
            // PTR Record cell
            const ptrCell = document.createElement('td');
            ptrCell.textContent = domain.ptr || 'N/A';
            row.appendChild(ptrCell);
            
            // VT Score cell
            const vtCell = document.createElement('td');
            if (domain.vt_score !== undefined) {
                const badge = document.createElement('span');
                badge.className = `badge ${domain.vt_score > 0 ? 'bg-danger' : 'bg-success'}`;
                badge.textContent = domain.vt_score;
                vtCell.appendChild(badge);
            } else {
                vtCell.textContent = 'N/A';
            }
            row.appendChild(vtCell);
            
            // Timestamp cell
            const timestampCell = document.createElement('td');
            timestampCell.textContent = new Date(domain.timestamp).toLocaleString();
            row.appendChild(timestampCell);
            
            tbody.appendChild(row);
        });
        
        table.appendChild(tbody);
        
        // Update the table container
        domainHistoryTable.innerHTML = '';
        domainHistoryTable.appendChild(table);
        domainHistoryTable.style.display = 'block';
    }
    
    // Load resolved domains from API
    function loadResolvedDomains() {
        // Show loading indicator
        resolvedDomainsTable.innerHTML = '<div class="text-center"><div class="spinner-border text-primary" role="status"><span class="visually-hidden">Loading...</span></div></div>';
        resolvedDomainsTable.style.display = 'block';
        emptyResolvedDomains.style.display = 'none';
        
        // Fetch resolved domains from API
        fetch('/api/v1/resolved/domains')
            .then(response => {
                if (!response.ok) {
                    return response.json().then(data => {
                        throw new Error(data.message || 'An error occurred while fetching resolved domains.');
                    });
                }
                return response.json();
            })
            .then(data => {
                // Update domain count
                const domainCount = data.resolved_domain_count || 0;
                document.getElementById('resolvedDomainsCount').textContent = domainCount;
                
                // Display resolved domains
                displayResolvedDomains(data.data);
            })
            .catch(error => {
                resolvedDomainsTable.innerHTML = `<div class="alert alert-danger">${error.message}</div>`;
                resolvedDomainsTable.style.display = 'block';
                emptyResolvedDomains.style.display = 'none';
            });
    }
    
    // Search resolved domains using regex
    function searchResolvedDomains() {
        const regex = resolvedDomainsRegex.value.trim();
        
        if (!regex) {
            // If no regex is provided, load all domains
            loadResolvedDomains();
            return;
        }
        
        // Show loading indicator
        resolvedDomainsTable.innerHTML = '<div class="text-center"><div class="spinner-border text-primary" role="status"><span class="visually-hidden">Loading...</span></div></div>';
        resolvedDomainsTable.style.display = 'block';
        emptyResolvedDomains.style.display = 'none';
        
        // Fetch resolved domains with regex filter
        fetch('/api/v1/resolved/search', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ regex: regex })
        })
            .then(response => {
                if (!response.ok) {
                    return response.json().then(data => {
                        throw new Error(data.message || 'An error occurred while searching resolved domains.');
                    });
                }
                return response.json();
            })
            .then(data => {
                // Update domain count
                const domainCount = data.resolved_domain_count || 0;
                document.getElementById('resolvedDomainsCount').textContent = domainCount;
                
                displayResolvedDomains(data.data);
            })
            .catch(error => {
                resolvedDomainsTable.innerHTML = `<div class="alert alert-danger">${error.message}</div>`;
                resolvedDomainsTable.style.display = 'block';
                emptyResolvedDomains.style.display = 'none';
            });
    }
    
    // Clear resolved domains
    function clearResolvedDomains() {
        // Show loading indicator
        resolvedDomainsTable.innerHTML = '<div class="text-center"><div class="spinner-border text-primary" role="status"><span class="visually-hidden">Loading...</span></div></div>';
        resolvedDomainsTable.style.display = 'block';
        emptyResolvedDomains.style.display = 'none';
        
        // Clear resolved domains via API
        fetch('/api/v1/resolved/clear', {
            method: 'POST'
        })
            .then(response => {
                if (!response.ok) {
                    return response.json().then(data => {
                        throw new Error(data.message || 'An error occurred while clearing resolved domains.');
                    });
                }
                return response.json();
            })
            .then(data => {
                // Reset domain count to 0
                document.getElementById('resolvedDomainsCount').textContent = '0';
                
                // Show empty message
                resolvedDomainsTable.style.display = 'none';
                emptyResolvedDomains.style.display = 'block';
            })
            .catch(error => {
                resolvedDomainsTable.innerHTML = `<div class="alert alert-danger">${error.message}</div>`;
                resolvedDomainsTable.style.display = 'block';
                emptyResolvedDomains.style.display = 'none';
            });
    }
    
    // Display resolved domains
    function displayResolvedDomains(domains) {
        if (!domains || domains.length === 0) {
            // Show empty message
            resolvedDomainsTable.style.display = 'none';
            emptyResolvedDomains.style.display = 'block';
            return;
        }
        
        // Hide empty message
        emptyResolvedDomains.style.display = 'none';
        
        // Create table
        const table = document.createElement('table');
        table.className = 'table table-striped table-hover';
        
        // Create table header
        const thead = document.createElement('thead');
        const headerRow = document.createElement('tr');
        ['Domain', 'IP Address', 'Title', 'Location', 'Timestamp'].forEach(header => {
            const th = document.createElement('th');
            th.textContent = header;
            headerRow.appendChild(th);
        });
        thead.appendChild(headerRow);
        table.appendChild(thead);
        
        // Create table body
        const tbody = document.createElement('tbody');
        
        // Sort domains by timestamp (newest first)
        domains.sort((a, b) => {
            return new Date(b.timestamp) - new Date(a.timestamp);
        });
        
        // Create table rows
        domains.forEach(domain => {
            const row = document.createElement('tr');
            
            // Domain cell
            const domainCell = document.createElement('td');
            domainCell.textContent = domain.domain;
            row.appendChild(domainCell);
            
            // IP Address cell
            const ipCell = document.createElement('td');
            ipCell.textContent = domain.ip || 'N/A';
            row.appendChild(ipCell);
            
            // Title cell
            const titleCell = document.createElement('td');
            titleCell.textContent = domain.title || 'N/A';
            row.appendChild(titleCell);
            
            // Location cell
            const locationCell = document.createElement('td');
            locationCell.textContent = domain.location || 'N/A';
            row.appendChild(locationCell);
            
            // Timestamp cell
            const timestampCell = document.createElement('td');
            timestampCell.textContent = new Date(domain.timestamp).toLocaleString();
            row.appendChild(timestampCell);
            
            tbody.appendChild(row);
        });
        
        table.appendChild(tbody);
        
        // Update the table container
        resolvedDomainsTable.innerHTML = '';
        resolvedDomainsTable.appendChild(table);
        resolvedDomainsTable.style.display = 'block';
    }
    
    // Generate geographic map
    function generateGeoMap(results) {
        if (!results || Object.keys(results).length === 0) return;
        
        // Initialize map if it doesn't exist
        if (!mapInstance) {
            mapInstance = L.map(geoMap).setView([0, 0], 2);
            
            // Add tile layer
            L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
                attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
            }).addTo(mapInstance);
        } else {
            // Clear existing markers
            mapInstance.eachLayer(layer => {
                if (layer instanceof L.Marker) {
                    mapInstance.removeLayer(layer);
                }
            });
        }
        
        // Collect IP addresses
        const ipAddresses = new Set();
        for (const domain in results) {
            const result = results[domain];
            if (result.IPAddr) {
                ipAddresses.add(result.IPAddr);
            }
        }
        
        // For demonstration purposes, we'll generate random coordinates for IPs
        // In a real application, you would use a geolocation API to get actual coordinates
        ipAddresses.forEach(ip => {
            // Generate random coordinates (for demo purposes)
            const lat = (Math.random() * 180) - 90;
            const lng = (Math.random() * 360) - 180;
            
            // Add marker
            L.marker([lat, lng])
                .addTo(mapInstance)
                .bindPopup(`<b>IP:</b> ${ip}`);
        });
    }
});
