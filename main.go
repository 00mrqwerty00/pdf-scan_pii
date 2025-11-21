package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ledongthuc/pdf"
)

// Result struct untuk menyimpan hasil scanning
type ScanResult struct {
	URL         string   `json:"url"`
	Names       []string `json:"names,omitempty"`
	Phones      []string `json:"phones,omitempty"`
	Error       string   `json:"error,omitempty"`
	ScanTime    string   `json:"scan_time"`
}

// Config untuk konfigurasi scanner
type Config struct {
	MaxWorkers    int           `json:"max_workers"`
	RequestDelay  time.Duration `json:"request_delay"`
	Timeout       time.Duration `json:"timeout"`
	UserAgent     string        `json:"user_agent"`
}

func main() {
	// Default konfigurasi
	config := Config{
		MaxWorkers:   5,
		RequestDelay: 2 * time.Second,
		Timeout:      30 * time.Second,
		UserAgent:    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
	}

	fmt.Println("🔍 PDF PII Scanner Tool")
	fmt.Println("======================")
	fmt.Println("Tool ini akan memindai file PDF dari Web Archive untuk mencari informasi sensitif")
	fmt.Println("seperti nomor telepon dan nama.\n")

	// Pilihan mode scanning
	reader := bufio.NewReader(os.Stdin)
	fmt.Println("Pilih mode scanning:")
	fmt.Println("1. Scan domain dari Web Archive")
	fmt.Println("2. Test single PDF URL")
	fmt.Print("Masukkan pilihan (1/2): ")
	choice, _ := reader.ReadString('\n')
	choice = strings.TrimSpace(choice)

	switch choice {
	case "1":
		scanDomainMode(reader, &config)
	case "2":
		testSinglePDFMode(&config)
	default:
		fmt.Println("❌ Pilihan tidak valid!")
	}
}

func scanDomainMode(reader *bufio.Reader, config *Config) {
	fmt.Print("\nMasukkan domain target (contoh: example.com): ")
	domain, _ := reader.ReadString('\n')
	domain = strings.TrimSpace(domain)

	if domain == "" {
		fmt.Println("❌ Domain tidak boleh kosong!")
		return
	}

	// Validasi domain
	if !isValidDomain(domain) {
		fmt.Printf("❌ Domain '%s' tidak valid!\n", domain)
		return
	}

	fmt.Printf("\n🎯 Memulai pemindaian untuk domain: %s\n", domain)
	fmt.Printf("⚙️ Konfigurasi: %d workers, delay %v, timeout %v\n",
		config.MaxWorkers, config.RequestDelay, config.Timeout)
	fmt.Println("--------------------------------------------------")

	// 1. Ambil URL dari Wayback Machine
	fmt.Println("📡 Mengambil URL dari Web Archive...")
	urls, err := fetchUrls(domain, config)
	if err != nil {
		fmt.Printf("❌ Gagal mengambil URL dari Wayback Machine: %v\n", err)
		return
	}
	fmt.Printf("✅ Ditemukan total %d URL.\n", len(urls))

	// 2. Filter hanya URL PDF
	pdfUrls := filterPdfs(urls)
	fmt.Printf("📄 Ditemukan %d URL PDF yang relevan.\n", len(pdfUrls))
	
	if len(pdfUrls) == 0 {
		fmt.Println("❌ Tidak ada file PDF yang ditemukan untuk domain ini.")
		return
	}

	fmt.Println("--------------------------------------------------")

	// 3. Analisis PDF dengan concurrent processing
	fmt.Println("🔍 Memulai analisis PDF...")
	results := analyzePdfsConcurrent(pdfUrls, config)

	// 4. Tampilkan hasil
	displayResults(results)

	// 5. Simpan hasil ke file
	fmt.Println("\n💾 MENYIMPAN HASIL...")
	
	// Save JSON
	if err := saveResultsToFile(results, domain); err != nil {
		fmt.Printf("⚠️ Gagal menyimpan hasil ke JSON: %v\n", err)
	} else {
		fmt.Printf("✅ Hasil JSON disimpan ke: results_%s.json\n", domain)
	}
	
	// Save CSV
	if err := saveResultsToCSV(results, domain); err != nil {
		fmt.Printf("⚠️ Gagal menyimpan hasil ke CSV: %v\n", err)
	} else {
		fmt.Printf("✅ Hasil CSV disimpan ke: results_%s.csv\n", domain)
	}

	fmt.Println("\n--------------------------------------------------")
	fmt.Println("🏁 Pemindaian Selesai.")
}

func testSinglePDFMode(config *Config) {
	fmt.Print("\nMasukkan URL PDF yang ingin di-test: ")
	reader := bufio.NewReader(os.Stdin)
	pdfURL, _ := reader.ReadString('\n')
	pdfURL = strings.TrimSpace(pdfURL)

	if pdfURL == "" {
		// Gunakan default URL sample
		pdfURL = "https://badungkab.go.id/storage/kab/file/BUPATI%20Data%20Export.pdf"
		fmt.Printf("Menggunakan default sample URL: %s\n", pdfURL)
	}

	testSinglePDF(pdfURL, config)
}

// Validasi domain
func isValidDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	
	// Basic domain validation regex
	domainRegex := regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$`)
	return domainRegex.MatchString(domain)
}

// Mengambil daftar URL dari Wayback Machine CDX API dengan rate limiting
func fetchUrls(domain string, config *Config) ([]string, error) {
	// URL sesuai permintaan: *.URL/*&output=text&fl=original&collapse=urlkey
	cdxUrl := fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=*.%s/*&output=text&fl=original&collapse=urlkey", domain)

	client := &http.Client{
		Timeout: config.Timeout,
	}

	req, err := http.NewRequest("GET", cdxUrl, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", config.UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Wayback Machine mengembalikan status: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	urls := strings.Split(string(body), "\n")
	var cleanUrls []string
	for _, u := range urls {
		if u != "" && isValidUrl(u) {
			cleanUrls = append(cleanUrls, u)
		}
	}
	return cleanUrls, nil
}

// Validasi URL
func isValidUrl(urlString string) bool {
	_, err := url.Parse(urlString)
	return err == nil
}

// Memfilter URL yang berakhiran .pdf (case-insensitive)
func filterPdfs(urls []string) []string {
	var pdfUrls []string
	for _, u := range urls {
		if strings.HasSuffix(strings.ToLower(u), ".pdf") {
			pdfUrls = append(pdfUrls, u)
		}
	}
	return pdfUrls
}

// Analisis PDF dengan concurrent processing
func analyzePdfsConcurrent(pdfUrls []string, config *Config) []ScanResult {
	var wg sync.WaitGroup
	results := make([]ScanResult, len(pdfUrls))
	resultChan := make(chan ScanResult, len(pdfUrls))

	// Create semaphore untuk membatasi concurrent workers
	semaphore := make(chan struct{}, config.MaxWorkers)

	for i, pdfUrl := range pdfUrls {
		wg.Add(1)
		go func(index int, url string) {
			defer wg.Done()
			
			// Acquire semaphore
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			// Rate limiting
			time.Sleep(config.RequestDelay)

			result := ScanResult{
				URL:      url,
				ScanTime: time.Now().Format(time.RFC3339),
			}

			fmt.Printf("🔍 Menganalisis [%d/%d]: %s\n", index+1, len(pdfUrls), url)
			
			if err := downloadAndAnalyze(url, &result, config); err != nil {
				result.Error = err.Error()
				fmt.Printf("   ⚠️ Gagal menganalisis PDF: %v\n", err)
			}

			resultChan <- result
		}(i, pdfUrl)
	}

	// Wait for all goroutines to complete
	go func() {
		wg.Wait()
		close(resultChan)
	}()

	// Collect results
	i := 0
	for result := range resultChan {
		results[i] = result
		i++
	}

	return results
}

// Mengunduh dan menganalisis PDF tanpa menyimpan ke disk
func downloadAndAnalyze(urlString string, result *ScanResult, config *Config) error {
	client := &http.Client{
		Timeout: config.Timeout,
	}

	req, err := http.NewRequest("GET", urlString, nil)
	if err != nil {
		return err
	}

	req.Header.Set("User-Agent", config.UserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("gagal mengunduh, status: %d", resp.StatusCode)
	}

	// Baca seluruh body respons ke dalam byte slice (di memori)
	pdfBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	// Buat io.ReaderAt dan tentukan ukuran
	reader := bytes.NewReader(pdfBytes)
	size := int64(len(pdfBytes))

	// Ekstraksi Teks dari memori
	content, err := readPdfFromReader(reader, size)
	if err != nil {
		return fmt.Errorf("gagal membaca teks dari PDF: %v", err)
	}

	// Analisis Teks
	extractInfo(result, content)

	return nil
}

// Membaca teks dari io.ReaderAt (data di memori)
func readPdfFromReader(r io.ReaderAt, size int64) (string, error) {
	pdfReader, err := pdf.NewReader(r, size)
	if err != nil {
		return "", err
	}

	totalPage := pdfReader.NumPage()
	var text strings.Builder
	for i := 1; i <= totalPage; i++ {
		page := pdfReader.Page(i)
		if page.V.IsNull() {
			continue
		}
		rows, _ := page.GetTextByRow()
		for _, row := range rows {
			for _, textHorizontal := range row.Content {
				text.WriteString(textHorizontal.S)
			}
			text.WriteString(" ")
		}
	}
	return text.String(), nil
}

// Logika untuk mengekstrak Nomor Telepon dan Nama dari Teks
func extractInfo(result *ScanResult, text string) {
	// Regex untuk Nomor Telepon Indonesia yang lebih akurat
	// Format: +62 8xx-xxxx-xxxx, 08xx-xxxx-xxxx, (021) 1234567, dll
	phoneRegex := regexp.MustCompile(`(?:(?:\+62|62)|0)[2-9][0-9]{7,11}|(?:\+62|62|0)[2-9][0-9]{2,4}[-\s\.]?[0-9]{4,8}|\(0[2-9]{1,3}\)[-\s\.]?[0-9]{4,8}`)

	// Regex untuk Nama yang lebih baik (mencakup nama Indonesia)
	// Format: dua kata atau lebih dengan huruf kapital di awal
	nameRegex := regexp.MustCompile(`\b([A-Z][a-z]{1,}(?:\s[A-Z][a-z]{1,}){1,3})\b`)

	foundPhones := phoneRegex.FindAllString(text, -1)
	foundNames := nameRegex.FindAllString(text, -1)

	// Filter dan deduplikasi nomor telepon
	uniquePhones := make(map[string]bool)
	for _, phone := range foundPhones {
		// Normalisasi nomor telepon
		normalized := normalizePhone(phone)
		if normalized != "" {
			uniquePhones[normalized] = true
		}
	}

	// Filter dan deduplikasi nama
	uniqueNames := make(map[string]bool)
	for _, name := range foundNames {
		// Filter nama yang terlalu pendek atau tidak relevan
		if len(strings.Fields(name)) >= 2 && isLikelyName(name) {
			uniqueNames[name] = true
		}
	}

	// Konversi ke slice
	for phone := range uniquePhones {
		result.Phones = append(result.Phones, phone)
	}

	for name := range uniqueNames {
		result.Names = append(result.Names, name)
	}
}

// Normalisasi nomor telepon
func normalizePhone(phone string) string {
	// Remove semua karakter kecuali digit, +, dan -
	re := regexp.MustCompile(`[^\d\+\-]`)
	normalized := re.ReplaceAllString(phone, "")
	
	// Basic validation
	if len(normalized) < 7 {
		return ""
	}
	
	return normalized
}

// Cek apakah string kemungkinan adalah nama
func isLikelyName(text string) bool {
	// Filter kata-kata yang bukan nama
	notNames := []string{
		"PDF", "HTTP", "HTTPS", "WWW", "COM", "ID", "CO", "ORG",
		"2023", "2024", "2025", "Januari", "Februari", "Maret", "April",
		"Mei", "Juni", "Juli", "Agustus", "September", "Oktober", "November", "Desember",
		"Senin", "Selasa", "Rabu", "Kamis", "Jumat", "Sabtu", "Minggu",
	}

	upperText := strings.ToUpper(text)
	for _, notName := range notNames {
		if strings.Contains(upperText, notName) {
			return false
		}
	}

	return true
}

// Tampilkan hasil scanning dengan format yang lebih mudah dibaca
func displayResults(results []ScanResult) {
	fmt.Println("\n" + strings.Repeat("=", 60))
	fmt.Println("📊 HASIL SCANNING PDF PII")
	fmt.Println(strings.Repeat("=", 60))
	
	totalPdfs := len(results)
	pdfsWithPII := 0
	totalNames := 0
	totalPhones := 0
	pdfsWithErrors := 0

	for _, result := range results {
		if len(result.Names) > 0 || len(result.Phones) > 0 {
			pdfsWithPII++
			totalNames += len(result.Names)
			totalPhones += len(result.Phones)
		}
		if result.Error != "" {
			pdfsWithErrors++
		}
	}

	// Summary Box
	fmt.Println("\n📈 SUMMARY:")
	fmt.Println("┌─────────────────────────────────────────────────────────┐")
	fmt.Printf("│ 📄 Total PDF yang dianalisis: %-28d │\n", totalPdfs)
	fmt.Printf("│ 🚨 PDF dengan PII ditemukan: %-28d │\n", pdfsWithPII)
	fmt.Printf("│ 👤 Total nama ditemukan: %-32d │\n", totalNames)
	fmt.Printf("│ 📞 Total nomor telepon ditemukan: %-25d │\n", totalPhones)
	fmt.Printf("│ ❌ PDF dengan error: %-34d │\n", pdfsWithErrors)
	fmt.Println("└─────────────────────────────────────────────────────────┘")

	if pdfsWithPII > 0 {
		fmt.Println("\n🔍 DETAIL PII YANG DITEMUKAN:")
		fmt.Println(strings.Repeat("-", 60))
		
		for i, result := range results {
			if len(result.Names) > 0 || len(result.Phones) > 0 {
				fmt.Printf("\n[%d] 📄 PDF #%d\n", i+1, i+1)
				fmt.Printf("    URL: %s\n", result.URL)
				fmt.Printf("    Scan Time: %s\n", result.ScanTime)
				
				if len(result.Names) > 0 {
					fmt.Printf("    👤 NAMA DITEMUKAN (%d):\n", len(result.Names))
					for j, name := range result.Names {
						fmt.Printf("       %d. %s\n", j+1, name)
					}
				}
				
				if len(result.Phones) > 0 {
					fmt.Printf("    📞 TELEPON DITEMUKAN (%d):\n", len(result.Phones))
					for j, phone := range result.Phones {
						fmt.Printf("       %d. %s\n", j+1, phone)
					}
				}
				fmt.Println(strings.Repeat("-", 60))
			}
		}
	}

	if pdfsWithErrors > 0 {
		fmt.Println("\n❌ ERROR LOG:")
		fmt.Println(strings.Repeat("-", 60))
		for i, result := range results {
			if result.Error != "" {
				fmt.Printf("\n[%d] ❌ Error pada PDF:\n", i+1)
				fmt.Printf("    URL: %s\n", result.URL)
				fmt.Printf("    Error: %s\n", result.Error)
			}
		}
		fmt.Println(strings.Repeat("-", 60))
	}
}

// Simpan hasil ke file JSON
func saveResultsToFile(results []ScanResult, domain string) error {
	filename := fmt.Sprintf("results_%s.json", strings.ReplaceAll(domain, ".", "_"))
	
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	
	return encoder.Encode(results)
}

// Simpan hasil ke file CSV
func saveResultsToCSV(results []ScanResult, domain string) error {
	filename := fmt.Sprintf("results_%s.csv", strings.ReplaceAll(domain, ".", "_"))
	
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	// Write CSV header
	csvHeader := "URL,ScanTime,Names,Phones,Error\n"
	file.WriteString(csvHeader)

	// Write data rows
	for _, result := range results {
		row := fmt.Sprintf("\"%s\",\"%s\",\"%s\",\"%s\",\"%s\"\n",
			result.URL,
			result.ScanTime,
			strings.Join(result.Names, "; "),
			strings.Join(result.Phones, "; "),
			result.Error)
		file.WriteString(row)
	}

	return nil
}

// Test function untuk single PDF dengan tampilan yang lebih mudah dibaca
func testSinglePDF(pdfURL string, config *Config) {
	fmt.Println("\n" + strings.Repeat("=", 60))
	fmt.Println("🧪 SINGLE PDF PII ANALYSIS")
	fmt.Println(strings.Repeat("=", 60))
	
	fmt.Printf("📄 Target URL: %s\n", pdfURL)
	fmt.Printf("⏰ Waktu Mulai: %s\n", time.Now().Format("02 Jan 2006 15:04:05"))
	fmt.Println(strings.Repeat("-", 60))
	fmt.Println("🔄 Sedang mengunduh dan menganalisis PDF...")
	
	result := ScanResult{
		URL:      pdfURL,
		ScanTime: time.Now().Format(time.RFC3339),
	}
	
	if err := downloadAndAnalyze(pdfURL, &result, config); err != nil {
		fmt.Printf("\n❌ ERROR TERJADI:\n")
		fmt.Printf("   Deskripsi: %v\n", err)
		fmt.Println(strings.Repeat("=", 60))
		return
	}
	
	fmt.Println("✅ Analisis selesai!")
	fmt.Println("\n" + strings.Repeat("=", 60))
	fmt.Println("📊 HASIL ANALISIS PII")
	fmt.Println(strings.Repeat("=", 60))
	
	// Summary Box
	fmt.Println("\n📈 SUMMARY:")
	fmt.Println("┌─────────────────────────────────────────────────────────┐")
	fmt.Printf("│ 👤 Total nama ditemukan: %-32d │\n", len(result.Names))
	fmt.Printf("│ 📞 Total telepon ditemukan: %-27d │\n", len(result.Phones))
	fmt.Printf("│ 🕒 Waktu scan: %-38s │\n", result.ScanTime)
	fmt.Println("└─────────────────────────────────────────────────────────┘")

	if len(result.Names) > 0 || len(result.Phones) > 0 {
		fmt.Println("\n🚨 PII DITEMUKAN!")
		fmt.Println(strings.Repeat("-", 60))
		
		if len(result.Names) > 0 {
			fmt.Printf("\n👤 NAMA YANG DITEMUKAN (%d):\n", len(result.Names))
			for i, name := range result.Names {
				fmt.Printf("   %d. %s\n", i+1, name)
			}
		}
		
		if len(result.Phones) > 0 {
			fmt.Printf("\n📞 NOMOR TELEPON YANG DITEMUKAN (%d):\n", len(result.Phones))
			for i, phone := range result.Phones {
				fmt.Printf("   %d. %s\n", i+1, phone)
			}
		}
	} else {
		fmt.Println("\n🟢 TIDAK ADA PII YANG DITEMUKAN")
		fmt.Println("   PDF ini aman dari informasi sensitif (nama/telepon)")
	}

	// Simpan hasil test ke file
	fmt.Println("\n💾 MENYIMPAN HASIL...")
	testResults := []ScanResult{result}
	
	// Save JSON
	if err := saveResultsToFile(testResults, "test_single_pdf"); err != nil {
		fmt.Printf("⚠️ Gagal menyimpan hasil test ke JSON: %v\n", err)
	} else {
		fmt.Println("✅ Hasil test JSON disimpan ke: results_test_single_pdf.json")
	}
	
	// Save CSV
	if err := saveResultsToCSV(testResults, "test_single_pdf"); err != nil {
		fmt.Printf("⚠️ Gagal menyimpan hasil test ke CSV: %v\n", err)
	} else {
		fmt.Println("✅ Hasil test CSV disimpan ke: results_test_single_pdf.csv")
	}
	
	fmt.Println("\n" + strings.Repeat("=", 60))
	fmt.Println("🏁 ANALISIS SELESAI")
	fmt.Println(strings.Repeat("=", 60))
}