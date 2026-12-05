# HEDnsExtractor Web Interface

The HEDnsExtractor Web Interface provides a user-friendly way to interact with the HEDnsExtractor tool through your web browser. This interface allows you to extract DNS information from Hurricane Electric's BGP Toolkit without using the command line.

## Getting Started

### Running the Web Interface

#### Using Go

```bash
# On Linux/macOS
./run_webapp.sh

# On Windows
run_webapp.bat
```

This will start both the API server and the web interface. The web interface will be available at http://localhost:3000.

#### Using Docker Compose

```bash
docker-compose up -d
```

This will start both the API server and the web interface in Docker containers. The web interface will be available at http://localhost:3000.

## Using the Web Interface

### Submitting Queries

1. Enter one or more targets in the "Targets" field. You can enter domains, IP addresses, or networks, one per line or separated by commas.
2. Optionally, enable VirusTotal filtering by checking the "Enable VirusTotal Filtering" checkbox and providing your VirusTotal API key and minimum score.
3. Optionally, enter a regex filter to filter the results.
4. Click the "Extract DNS Information" button to submit your query.

### Viewing Results

The results will be displayed in two formats:

1. **JSON View**: A formatted JSON representation of the results.
2. **Table View**: A user-friendly table showing the domains, IP addresses, PTR records, and VirusTotal scores.

### Working with Results

You can:

- **Copy Results**: Click the copy button to copy the JSON results to your clipboard.
- **Download Results**: Click the download button to open a dialog where you can select which fields to include in the download:
  - Domain
  - IP Address
  - PTR Record
  - VT Score
  
  After selecting the desired fields, click the "Download" button to download the filtered results as a JSON file.

## Features

### Dark Mode

The web interface supports a dark mode for better visibility in low-light environments:

1. Toggle the "Dark Mode" switch in the header to switch between light and dark themes.
2. Your preference will be saved and remembered for future visits.

### Scan History

The web interface keeps track of your scan history:

1. Previous scans are displayed in the sidebar on the right.
2. Click on any history item to reload those results.
3. Use the eye icon to show/hide the history list.
4. Use the trash icon to clear all history.
5. History is stored locally in your browser and persists between sessions.

### VirusTotal Integration

The web interface supports VirusTotal integration, allowing you to filter results based on VirusTotal scores. To use this feature:

1. Check the "Enable VirusTotal Filtering" checkbox.
2. Enter your VirusTotal API key.
3. Set the minimum VirusTotal score to filter results.

### Regex Filtering

You can filter the results using regular expressions. For example, to show only domains that match a specific pattern, enter a regex like `.*\.example\.com` in the "Regex Filter" field.

### Sorted Results

Results are automatically sorted by VirusTotal score (highest first), making it easier to identify potentially malicious domains.

### Resizable Results Table

You can resize the results table to see more or less information at once:

1. Click the resize button in the top-right corner of the results card.
2. Drag the bottom edge of the results table to resize it.
3. Click the resize button again to disable resizing.

### Progress Tracking

The web interface shows the progress of your scan:

1. A progress bar indicates the percentage of completion.
2. The estimated time remaining is displayed.
3. The number of processed targets is shown.

<!-- Data Visualization section removed as requested -->

### Customizable Downloads

When downloading results as JSON, you can select which fields to include:

1. Domain
2. IP Address
3. PTR Record
4. VT Score

## Troubleshooting

### API Server Connection Issues

If you see an error message indicating that the web interface cannot connect to the API server, make sure:

1. The API server is running on port 8080.
2. There are no firewall rules blocking the connection.
3. If you're using Docker, make sure the containers are running and can communicate with each other.

### Browser Compatibility

The web interface is designed to work with modern browsers. If you encounter any issues, try using the latest version of Chrome, Firefox, or Edge.

## Development

### Project Structure

- `cmd/webapp/webapp.go`: The main web server file.
- `web/templates/index.html`: The HTML template for the web interface.
- `web/static/css/styles.css`: CSS styles for the web interface.
- `web/static/js/app.js`: JavaScript code for the web interface.
- `web/static/img/`: Directory for images used in the web interface.

### Customizing the Web Interface

You can customize the web interface by modifying the HTML, CSS, and JavaScript files in the `web` directory. After making changes, restart the web server to see the changes.
