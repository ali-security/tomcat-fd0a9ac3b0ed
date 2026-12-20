/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.http;

public class RequestUtil {

    private RequestUtil() {
        // Hide default constructor as this is a utility class
    }


    /**
     * Collapse any run of leading <code>/</code> and <code>\</code> characters
     * in a request URI to a single <code>/</code>. Browsers treat
     * <code>\</code> as <code>/</code> so, to avoid a redirect to a URI such as
     * <code>//host</code> or <code>/\host</code> being interpreted as a
     * protocol relative redirect to a different host, both characters must be
     * handled.
     *
     * @param uri The URI to process
     *
     * @return The URI with any leading run of slashes and backslashes replaced
     *         with a single slash
     */
    public static String collapseLeadingSlashes(String uri) {
        int i = 0;
        final int len = uri.length();
        while (i < len && (uri.charAt(i) == '/' || uri.charAt(i) == '\\')) {
            i++;
        }
        if (i == 0 || i == 1 && uri.charAt(0) == '/') {
            return uri;
        }
        return "/" + uri.substring(i);
    }


    /**
     * Normalize a relative URI path that may have relative values ("/./",
     * "/../", and so on ) it it.  <strong>WARNING</strong> - This method is
     * useful only for normalizing application-generated paths.  It does not
     * try to perform security checks for malicious input.
     *
     * @param path Relative path to be normalized
     *
     * @return The normalized path or <code>null</code> if the path cannot be
     *         normalized
     */
    public static String normalize(String path) {
        return normalize(path, true);
    }


    /**
     * Normalize a relative URI path that may have relative values ("/./",
     * "/../", and so on ) it it.  <strong>WARNING</strong> - This method is
     * useful only for normalizing application-generated paths.  It does not
     * try to perform security checks for malicious input.
     *
     * @param path Relative path to be normalized
     * @param replaceBackSlash Should '\\' be replaced with '/'
     *
     * @return The normalized path or <code>null</code> if the path cannot be
     *         normalized
     */
    public static String normalize(String path, boolean replaceBackSlash) {

        if (path == null) {
            return null;
        }

        // Create a place for the normalized path
        String normalized = path;

        if (replaceBackSlash && normalized.indexOf('\\') >= 0)
            normalized = normalized.replace('\\', '/');

        // Add a leading "/" if necessary
        if (!normalized.startsWith("/"))
            normalized = "/" + normalized;

        boolean addedTrailingSlash = false;
        if (normalized.endsWith("/.") || normalized.endsWith("/..")) {
            normalized = normalized + "/";
            addedTrailingSlash = true;
        }

        // Resolve occurrences of "//" in the normalized path
        // Single pass so that a long run of '/' is not O(n^2)
        int doubleSlash = normalized.indexOf("//");
        if (doubleSlash >= 0) {
            StringBuilder sb = new StringBuilder(normalized.length());
            sb.append(normalized, 0, doubleSlash + 1);
            for (int i = doubleSlash + 2; i < normalized.length(); i++) {
                char c = normalized.charAt(i);
                if (c == '/' && sb.charAt(sb.length() - 1) == '/') {
                    continue;
                }
                sb.append(c);
            }
            normalized = sb.toString();
        }

        // Resolve occurrences of "/./" and "/../" in the normalized path. Single pass over the path segments so that
        // many such segments are not O(n^2). At this point there are no empty segments except after a trailing '/'.
        if (normalized.contains("/./") || normalized.contains("/../")) {
            int length = normalized.length();
            StringBuilder sb = new StringBuilder(length);
            int start = 1;
            while (start <= length) {
                int end = normalized.indexOf('/', start);
                if (end < 0) {
                    end = length;
                }
                int segmentLength = end - start;
                if (segmentLength == 0) {
                    // Only occurs for the trailing '/'
                    sb.append('/');
                } else if (segmentLength == 1 && normalized.charAt(start) == '.') {
                    // "/./" - ignore
                } else if (segmentLength == 2 && normalized.charAt(start) == '.' &&
                        normalized.charAt(start + 1) == '.') {
                    if (sb.length() == 0) {
                        return null; // Trying to go outside our context
                    }
                    sb.setLength(sb.lastIndexOf("/"));
                } else {
                    sb.append('/').append(normalized, start, end);
                }
                start = end + 1;
            }
            normalized = sb.toString();
        }

        if (normalized.length() > 1 && addedTrailingSlash) {
            // Remove the trailing '/' we added to that input and output are
            // consistent w.r.t. to the presence of the trailing '/'.
            normalized = normalized.substring(0, normalized.length() - 1);
        }

        // Return the normalized path that we have completed
        return normalized;
    }
}
