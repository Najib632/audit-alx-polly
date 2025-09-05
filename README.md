# Web Application Security Audit Findings

This document summarizes the findings from the security audit performed on the web application.

---

## 1. Stored Cross-Site Scripting (XSS) in Poll Creation

- **Severity**: High
- **Details**: In `app/lib/actions/poll-actions.ts`, the `createPoll` and `updatePoll` functions take `formData` and directly insert the `question` and `options` values into the Supabase database without any sanitization. An attacker could inject malicious scripts into a poll's question or options, which would then be executed in the browsers of users viewing the poll.
- **Evidence**:
  ```typescript
  // File: app/lib/actions/poll-actions.ts

  export async function createPoll(formData: FormData) {
    // ...
    const question = formData.get("question") as string;
    const options = formData.getAll("options").filter(Boolean) as string[];
    // ...
    const { error } = await supabase.from("polls").insert([
      {
        user_id: user.id,
        question, // Raw input is saved to the database
        options,  // Raw input is saved to the database
      },
    ]);
    // ...
  }
  ```
- **Recommendation**: Implement server-side input sanitization before storing data. Use a library like `dompurify` (run through `jsdom` on the server) to strip any potentially malicious HTML from the `question` and `options` inputs.

---

## 2. Insecure Direct Object Reference (IDOR) in Delete Functionality

- **Severity**: High
- **Details**: In `app/lib/actions/poll-actions.ts`, the `deletePoll` function deletes a poll using only its `id`. It does not verify that the user making the request is the owner of the poll. This allows any authenticated user to delete any other user's poll by calling this server action with the correct poll ID.
- **Evidence**:
  ```typescript
  // File: app/lib/actions/poll-actions.ts

  export async function deletePoll(id: string) {
    const supabase = await createClient();
    // The query is missing a check for user_id, allowing any user to delete the poll.
    const { error } = await supabase.from("polls").delete().eq("id", id);
    if (error) return { error: error.message };
    revalidatePath("/polls");
    return { error: null };
  }
  ```
- **Recommendation**: Modify the `deletePoll` function to enforce ownership. The delete operation should also match the `user_id` from the current session, similar to how the `updatePoll` function works.
  ```typescript
  // Recommended Fix

  export async function deletePoll(id: string) {
    const supabase = await createClient();
    const { data: { user } } = await supabase.auth.getUser();

    if (!user) {
      return { error: "You must be logged in to delete a poll." };
    }

    const { error } = await supabase
      .from("polls")
      .delete()
      .eq("id", id)
      .eq("user_id", user.id); // Add this ownership check

    if (error) return { error: error.message };
    revalidatePath("/polls");
    return { error: null };
  }
  ```

---

## 3. Admin Route Unprotected

- **Severity**: High
- **Details**: The page at `app/(dashboard)/admin/page.tsx` is accessible to any authenticated user. It fetches and displays all polls from all users, and allows deletion of any poll. There is no role-based access control check to ensure the user is an administrator.
- **Evidence**: The component is a client-side component that directly fetches all polls without any server-side authorization check.
  ```typescript
  // File: app/(dashboard)/admin/page.tsx

  "use client";
  // ...
  export default function AdminPage() {
    // ...
    const fetchAllPolls = async () => {
      const supabase = createClient();

      // This fetch does not verify user role.
      const { data, error } = await supabase
        .from("polls")
        .select("*")
        .order("created_at", { ascending: false });
      // ...
    };
    // ...
  }
  ```
- **Recommendation**: Implement server-side role-based access control. Add a `role` attribute to users in the database. Before rendering the admin page, verify the user's role on the server-side and redirect or return a "403 Forbidden" error if they are not an admin.

---

## 4. Verbose Error Messages Returned to Client

- **Severity**: Medium
- **Details**: Server actions in `app/lib/actions/auth-actions.ts` and `app/lib/actions/poll-actions.ts` catch errors from Supabase and return the raw error message directly to the client. This can leak sensitive implementation details about the database schema or internal logic.
- **Evidence**:
  ```typescript
  // File: app/lib/actions/poll-actions.ts

  export async function createPoll(formData: FormData) {
    // ...
    const { error } = await supabase.from("polls").insert([/* ... */]);

    if (error) {
      // The raw error message is returned to the client.
      return { error: error.message };
    }
    // ...
  }
  ```
- **Recommendation**: Sanitize error messages. Instead of returning the raw database error, return a generic error message to the client (e.g., "An unexpected error occurred") and log the detailed error on the server for debugging purposes.

---

## 5. Missing Security Headers

- **Severity**: Low
- **Details**: The `next.config.ts` file does not specify any custom security headers. Explicitly setting headers like `Content-Security-Policy`, `Strict-Transport-Security`, and `X-Content-Type-Options` provides an additional layer of defense against various web attacks.
- **Evidence**:
  ```typescript
  // File: next.config.ts

  import type { NextConfig } from "next";

  const nextConfig: NextConfig = {
    /* config options here */
  };

  export default nextConfig;
  ```
- **Recommendation**: Add a `headers` block to `next.config.ts` to apply security headers to all routes. A strong `Content-Security-Policy` (CSP) is highly recommended, though it requires careful configuration to not break application functionality.
  ```typescript
  // Recommended Fix (in next.config.ts)

  const nextConfig: NextConfig = {
    async headers() {
      return [
        {
          source: '/:path*',
          headers: [
            {
              key: 'X-Content-Type-Options',
              value: 'nosniff',
            },
            {
              key: 'Content-Security-Policy',
              value: "default-src 'self'; script-src 'self' 'unsafe-eval' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src * blob: data:; media-src 'none'; connect-src *; font-src 'self';",
            },
            {
              key: 'Strict-Transport-Security',
              value: 'max-age=31536000; includeSubDomains; preload',
            },
          ],
        },
      ];
    },
  };
  ```
