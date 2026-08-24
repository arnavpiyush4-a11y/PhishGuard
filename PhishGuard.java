import java.util.ArrayList;
import java.util.Scanner;
public class PhishGuard {
    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);
        System.out.println("=================================");
        System.out.println("        PHISHGUARD");
        System.out.println("   Phishing URL Detector");
        System.out.println("=================================");
        System.out.print("Enter a URL: ");
        String url = sc.nextLine();
        if (!isValidURL(url)) {
            System.out.println("Invalid URL format");
            sc.close();
            return;
        }
        System.out.println("Valid URL format");
        String domain = extractDomain(url);
        System.out.println("Domain: " + domain);
        int riskScore = analyzeURL(url);
        System.out.println("---------------------------------");
        System.out.println("         PHISHGUARD REPORT");
        System.out.println("---------------------------------");
        System.out.println("URL: " + url);
        System.out.println("Domain: " + domain);
        System.out.println("Risk Score: " + riskScore);
        System.out.println("Warnings:");
        showWarnings(url, domain);
        if (riskScore <= 3) {
            System.out.println("Risk Level: LOW");
            System.out.println("Result: URL has few suspicious indicators.");
        } else if (riskScore <= 7) {
            System.out.println("Risk Level: MEDIUM");
            System.out.println("Result: URL may be suspicious.");
        } else {
            System.out.println("Risk Level: HIGH");
            System.out.println("Result: URL is likely to be phishing.");
        }
        System.out.println("=================================");
        sc.close();
    }
    public static boolean isValidURL(String url) {
        return url.startsWith("https://") || url.startsWith("http://");
    }
    public static int checkHTTPS(String url) {
        if (url.startsWith("https://")) {
            return 0;
        }
        return 2;
    }
    public static int checkURLLength(String url) {
        if (url.length() > 75) {
            return 2;
        }
        return 0;
    }
    public static int checkAtSymbol(String url) {
        if (url.contains("@")) {
            return 3;
        }
        return 0;
    }
    public static int checkSuspiciousWords(String url, ArrayList<String> suspiciousWords) {
        int score = 0;
        String lowerURL = url.toLowerCase();

        for (String word : suspiciousWords) {
            if (lowerURL.contains(word)) {
                if (word.equals("login") || word.equals("verify") || word.equals("secure") || word.equals("bank")) {
                    score += 2;
                } else {
                    score += 1;
                }
            }
        }
        return score;
    }
    public static int checkIPAddress(String url) {
        if (checkIPAddressOnly(url)) {
            return 3;
        }
        return 0;
    }
    public static boolean checkIPAddressOnly(String url) {
        String domain = extractDomain(url);
        String[] parts = domain.split("\\.");

        if (parts.length != 4) {
            return false;
        }

        for (String part : parts) {
            try {
                int number = Integer.parseInt(part);
                if (number < 0 || number > 255) {
                    return false;
                }
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }
    public static boolean hasInvalidIPAddress(String url) {
    String domain = extractDomain(url);
    String[] parts = domain.split("\\.");

    if (parts.length != 4) {
        return false;
    }

    boolean looksLikeIP = true;

    for (String part : parts) {
        try {
            Integer.parseInt(part);
        } catch (NumberFormatException e) {
            looksLikeIP = false;
            break;
        }
    }

    if (!looksLikeIP) {
        return false;
    }

    return !checkIPAddressOnly(url);
    }
    public static String extractDomain(String url) {
        String domain = url;
        if (domain.startsWith("https://")) {
            domain = domain.substring(8);
        } else if (domain.startsWith("http://")) {
            domain = domain.substring(7);
        }
        int slashIndex = domain.indexOf("/");
        if (slashIndex != -1) {
            domain = domain.substring(0, slashIndex);
        }
        int questionIndex = domain.indexOf("?");
        if (questionIndex != -1) {
            domain = domain.substring(0, questionIndex);
        }
        int portIndex = domain.indexOf(":");
        if (portIndex != -1) {
            domain = domain.substring(0, portIndex);
        }
        return domain.toLowerCase();
    }
    public static int checkSuspiciousDomain(String domain) {
        int score = 0;
        if (domain.contains("-")) {
            score += 1;
        }
        if (domain.length() > 30) {
            score += 2;
        }
        if (domain.contains("login")) {
            score += 2;
        }
        if (domain.contains("verify")) {
            score += 2;
        }

        if (domain.contains("secure")) {
            score += 2;
        }

        if (domain.contains("bank")) {
            score += 2;
        }

        return score;
    }
    public static int checkSubdomains(String domain) {
        if (checkIPAddressOnly(domain)) {
            return 0;
        }

        String[] parts = domain.split("\\.");

        if (parts.length > 4) {
            return 2;
        }
        return 0;
    }
    public static int checkSuspiciousCharacters(String url) {
        int score = 0;
        if (url.contains("%")) {
            score += 1;
        }

        if (url.contains("_")) {
            score += 1;
        }

        if (url.contains("..")) {
            score += 3;
        }

        return score;
    }
    public static int checkSuspiciousTLD(String domain) {
        String[] suspiciousTLDs = {
            ".xyz", ".top", ".click", ".work", ".zip", ".tk", ".ml", ".ga", ".cf"
        };

        for (String tld : suspiciousTLDs) {
            if (domain.endsWith(tld)) {
                return 2;
            }
        }
        return 0;
    }
    public static int checkDigitHeavyDomain(String domain) {
    String[] parts = domain.split("\\.");
    boolean looksLikeIP = parts.length == 4;

    if (looksLikeIP) {
        for (String part : parts) {
            try {
                Integer.parseInt(part);
            } catch (NumberFormatException e) {
                looksLikeIP = false;
                break;
            }
        }
    }

    if (looksLikeIP) {
        return 0;
    }

    int digitCount = 0;
    for (int i = 0; i < domain.length(); i++) {
        if (Character.isDigit(domain.charAt(i))) {
            digitCount++;
        }
    }

    if (digitCount >= 4) {
        return 2;
    }
    return 0;
}
    public static int analyzeURL(String url) {
        int riskScore = 0;
        String domain = extractDomain(url);
        riskScore += checkSuspiciousDomain(domain);
        riskScore += checkSubdomains(domain);
        riskScore += checkSuspiciousCharacters(url);
        riskScore += checkHTTPS(url);
        riskScore += checkURLLength(url);
        riskScore += checkAtSymbol(url);
        riskScore += checkIPAddress(url);
        riskScore += checkSuspiciousTLD(domain);
        riskScore += checkDigitHeavyDomain(domain);
        if (hasInvalidIPAddress(url)) {
        riskScore += 3;
    }
        return riskScore;
    }
    public static void showWarnings(String url, String domain) {
        boolean warningFound = false;
        if (url.startsWith("http://")) {
            System.out.println("- Website is not using HTTPS");
            warningFound = true;
        }
        if (url.contains("@")) {
            System.out.println("- @ symbol detected");
            warningFound = true;
        }
        if (url.length() > 75) {
            System.out.println("- URL is unusually long");
            warningFound = true;
        }
        if (domain.contains("-")) {
            System.out.println("- Hyphen found in domain");
            warningFound = true;
        }
        if (url.contains("%")) {
            System.out.println("- Encoded character detected");
            warningFound = true;
        }
        if (url.contains("_")) {
            System.out.println("- Underscore detected");
            warningFound = true;
        }
        if (url.contains("..")) {
            System.out.println("- Multiple consecutive dots detected");
            warningFound = true;
        }
        if (hasInvalidIPAddress(url)) {
            System.out.println("- Invalid IP address detected");
            warningFound = true;
        }
        if (checkIPAddressOnly(url)) {
            System.out.println("- IP address used instead of a domain");
            warningFound = true;
        }
        if (domain.contains("login")) {
            System.out.println("- Suspicious word 'login' found in domain");
            warningFound = true;
        }
        if (domain.contains("verify")) {
            System.out.println("- Suspicious word 'verify' found in domain");
            warningFound = true;
        }
        if (domain.contains("secure")) {
            System.out.println("- Suspicious word 'secure' found in domain");
            warningFound = true;
        }
        if (domain.contains("bank")) {
            System.out.println("- Suspicious word 'bank' found in domain");
            warningFound = true;
        }
        if (domain.length() > 30) {
            System.out.println("- Domain is unusually long");
            warningFound = true;
        }
        String[] parts = domain.split("\\.");
        if (parts.length > 4) {
            System.out.println("- Too many subdomains detected");
            warningFound = true;
        }
        if (checkSuspiciousTLD(domain) > 0) {
            System.out.println("- Suspicious top-level domain detected");
            warningFound = true;
        }
        if (checkDigitHeavyDomain(domain) > 0) {
            System.out.println("- Domain contains many numbers");
            warningFound = true;
        }
        if (!warningFound) {
            System.out.println("- No suspicious indicators detected");
        }
    }
    public static void runTestCases() {
        String[] testURLs = {
            "https://www.google.com",
            "https://www.google.com/login",
            "https://secure-paypal-login.com/verify",
            "http://192.168.1.100/login@verify",
            "https://www..google.com/login",
            "https://secure-login.com/account%20verify",
            "https://secure123456.xyz/login",
            "https://login.account.verify.example.com" };
        for (String url : testURLs) {
            System.out.println("---------------------------------");
            System.out.println("Testing URL: " + url);

            if (!isValidURL(url)) {
                System.out.println("Invalid URL format");
                continue;
            }
            String domain = extractDomain(url);
            int riskScore = analyzeURL(url);
            System.out.println("Domain: " + domain);
            System.out.println("Risk Score: " + riskScore);
            System.out.println("Warnings:");
            showWarnings(url, domain);
            if (riskScore <= 3) {
                System.out.println("Risk Level: LOW");
                System.out.println("Result: URL has few suspicious indicators.");
            } else if (riskScore <= 7) {
                System.out.println("Risk Level: MEDIUM");
                System.out.println("Result: URL may be suspicious.");
            } else {
                System.out.println("Risk Level: HIGH");
                System.out.println("Result: URL is likely to be phishing.");
            }
        }
    }
}