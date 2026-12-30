part of cybersecurity_toolkit;

class URLExpander {
  /// Expands shortened/redirect URLs to get the actual final destination URL
  /// Handles: bit.ly, tinyurl, LinkedIn redirects, etc.
  static Future<String> expandURL(String url) async {
    try {
      // Clean up the URL
      String cleanUrl = url.trim();

      // Ensure URL has a scheme
      if (!cleanUrl.startsWith('http://') && !cleanUrl.startsWith('https://')) {
        cleanUrl = 'https://$cleanUrl';
      }

      // Create HTTP client that doesn't automatically follow redirects
      final client = HttpClient();

      String currentUrl = cleanUrl;
      int redirectCount = 0;
      const maxRedirects = 10; // Prevent infinite loops

      while (redirectCount < maxRedirects) {
        try {
          final uri = Uri.parse(currentUrl);
          final request = await client.getUrl(uri);
          request.followRedirects = false; // Don't auto-follow
          request.headers.set('User-Agent',
              'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36');

          final response = await request.close();

          // Check if it's a redirect
          if (response.statusCode >= 300 && response.statusCode < 400) {
            final location = response.headers.value('location');
            if (location != null) {
              // Handle relative redirects
              if (location.startsWith('/')) {
                currentUrl = '${uri.scheme}://${uri.host}$location';
              } else if (!location.startsWith('http')) {
                currentUrl = '${uri.scheme}://${uri.host}/$location';
              } else {
                currentUrl = location;
              }

              redirectCount++;
              continue;
            }
          }

          // No more redirects, we've reached the final URL

          await response.drain();
          break;
        } catch (e) {
          break;
        }
      }

      client.close();
      return currentUrl;
    } catch (e) {
      return url; // Return original URL if expansion fails
    }
  }
}
