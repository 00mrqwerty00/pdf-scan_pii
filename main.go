package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/ledongthuc/pdf"
)

// GANTI INI dengan domain target Anda (e.g., "google.com")
const TARGET_DOMAIN = "batam.go.id"

func main() {
	fmt.Printf("🎯 Memulai pemindaian in-memory untuk domain: %s\n", TARGET_DOMAIN)
	fmt.Println("--------------------------------------------------")

	// 1. Ambil URL dari Wayback Machine
	urls, err := fetchUrls(TARGET_DOMAIN)
	if err != nil {
		fmt.Printf("❌ Gagal mengambil URL dari Wayback Machine: %v\n", err)
		return
	}
	fmt.Printf("✅ Ditemukan total %d URL.\n", len(urls))

	// 2. Filter hanya URL PDF
	pdfUrls := filterPdfs(urls)
	fmt.Printf("📄 Ditemukan %d URL PDF yang relevan.\n", len(pdfUrls))
	fmt.Println("--------------------------------------------------")

	// 3. Unduh dan Analisis (In-Memory)
	for _, pdfUrl := range pdfUrls {
		fmt.Printf("\n🔍 Menganalisis: %s\n", pdfUrl)
		if err := downloadAndAnalyze(pdfUrl); err != nil {
			fmt.Printf("   ⚠️ Gagal menganalisis PDF: %v\n", err)
		}
	}

	fmt.Println("\n--------------------------------------------------")
	fmt.Println("🏁 Pemindaian Selesai.")
}

// Mengambil daftar URL dari Wayback Machine CDX API
func fetchUrls(domain string) ([]string, error) {
	// URL sesuai permintaan: *.URL/*&output=text&fl=original&collapse=urlkey
	cdxUrl := fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=*.%s/*&output=text&fl=original&collapse=urlkey", domain)

	resp, err := http.Get(cdxUrl)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("wayback Machine mengembalikan status: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	urls := strings.Split(string(body), "\n")
	var cleanUrls []string
	for _, url := range urls {
		if url != "" {
			cleanUrls = append(cleanUrls, url)
		}
	}
	return cleanUrls, nil
}

// Memfilter URL yang berakhiran .pdf (case-insensitive)
func filterPdfs(urls []string) []string {
	var pdfUrls []string
	for _, url := range urls {
		if strings.HasSuffix(strings.ToLower(url), ".pdf") {
			pdfUrls = append(pdfUrls, url)
		}
	}
	return pdfUrls
}

// Mengunduh file PDF ke memori, dan menganalisisnya tanpa menyimpan ke disk.
func downloadAndAnalyze(url string) error {
	// Unduh file (memastikan respons tidak terlalu besar, bisa ditambahkan batas ukuran)
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("gagal mengunduh, status: %d", resp.StatusCode)
	}

	// 1. Baca seluruh body respons ke dalam byte slice (di memori)
	pdfBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	// 2. Buat io.ReaderAt dan tentukan ukuran
	reader := bytes.NewReader(pdfBytes)
	size := int64(len(pdfBytes))

	// 3. Ekstraksi Teks dari memori
	content, err := readPdfFromReader(reader, size)
	if err != nil {
		return fmt.Errorf("gagal membaca teks dari PDF: %v", err)
	}

	// 4. Analisis Teks
	extractInfo(url, content)

	return nil
}

// Membaca teks dari io.ReaderAt (data di memori)
func readPdfFromReader(r io.ReaderAt, size int64) (string, error) {
	// pdf.NewReader membutuhkan io.ReaderAt dan ukuran file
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
func extractInfo(url string, text string) {
	// Regex untuk Nomor Telepon (Mencakup format umum Indonesia/Internasional)
	// Contoh: (021) 1234567, 0812-3456-7890, +62 812 345 678
	phoneRegex := regexp.MustCompile(`(\(?\+\d{1,4}\)?[\s\.\-\/]*\d{1,4}[\s\.\-\/]*\d{3,4}[\s\.\-\/]*\d{3,4}[\s\.\-\/]*\d*|\d{4}-\d{4}-\d{4})`)

	// Regex untuk Nama (Kapitalisasi diikuti huruf kecil, setidaknya dua kata)
	nameRegex := regexp.MustCompile(`([A-Z][a-z]{1,})\s([A-Z][a-z]{1,})`)

	foundPhones := phoneRegex.FindAllString(text, -1)
	foundNames := nameRegex.FindAllString(text, -1)

	if len(foundPhones) > 0 || len(foundNames) > 0 {
		fmt.Println("   🚨 **POTENSI INFORMASI SENSITIF DITEMUKAN** 🚨")

		if len(foundNames) > 0 {
			uniqueNames := make(map[string]bool)
			for _, n := range foundNames {
				uniqueNames[n] = true
			}
			var displayNames []string
			for n := range uniqueNames {
				displayNames = append(displayNames, n)
			}
			fmt.Printf("   -> Nama Ditemukan: %s\n", strings.Join(displayNames, "; "))
		}

		if len(foundPhones) > 0 {
			uniquePhones := make(map[string]bool)
			for _, p := range foundPhones {
				// Normalisasi dasar untuk mengurangi duplikat
				normalizedPhone := strings.TrimSpace(p)
				uniquePhones[normalizedPhone] = true
			}
			var displayPhones []string
			for p := range uniquePhones {
				displayPhones = append(displayPhones, p)
			}
			fmt.Printf("   -> Nomor Telepon Ditemukan: %s\n", strings.Join(displayPhones, "; "))
		}
	} else {
		fmt.Println("   🟢 Tidak ada informasi sensitif (Nama/Telepon) yang ditemukan.")
	}
}