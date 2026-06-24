package com.re.jwt_securityfix;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

import java.security.Key;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

public class SecureTokenService {
    // Khắc phục 1: Lấy secret key từ biến môi trường (Environment Variable)
    // Thay vì hardcode, ta yêu cầu hệ thống cung cấp khóa qua biến "JWT_SECRET_KEY"
    private static final String SECRET_KEY_ENV = System.getenv("JWT_SECRET_KEY");

    // Khắc phục 2: Thời gian sống Access Token ngắn gọn lại thành 15 phút
    private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;

    private Key getSigningKey() {
        String secret = SECRET_KEY_ENV;
        // Xử lý fallback cho mục đích mô phỏng/chạy thử nếu biến môi trường chưa được set
        if (secret == null || secret.trim().isEmpty()) {
            System.err.println("CẢNH BÁO: Biến môi trường JWT_SECRET_KEY chưa được cấu hình!");
            secret = "ThisIsAVerySecureAndLongSecretKeyForJWT256Bits_DoNotHardcodeInProd!";
        }

        // Đảm bảo secret đủ độ dài (ít nhất 32 bytes/256 bits cho HS256)
        if (secret.getBytes().length < 32) {
            throw new IllegalArgumentException("Secret key quá ngắn. Cần ít nhất 32 bytes cho thuật toán HS256.");
        }
        return Keys.hmacShaKeyFor(secret.getBytes());
    }

    public String generateAccessToken(String username) {
        Instant now = Instant.now();
        // Thay đổi sang đơn vị ChronoUnit.MINUTES và giá trị là 15 phút
        Instant expiry = now.plus(ACCESS_TOKEN_EXPIRATION_MINUTES, ChronoUnit.MINUTES);
        
        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(expiry))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder().setSigningKey(getSigningKey()).build().parseClaimsJws(token);
            return true;
        } catch (ExpiredJwtException e) {
            System.out.println("Validation Error: Token đã hết hạn (Expired).");
            return false;
        } catch (Exception e) {
            System.out.println("Validation Error: Chữ ký không hợp lệ hoặc token bị hỏng.");
            return false;
        }
    }

    public static void main(String[] args) throws InterruptedException {
        SecureTokenService service = new SecureTokenService();
        String username = "testUser";

        System.out.println("=== 1. KIỂM TRA TẠO VÀ XÁC THỰC TOKEN HỢP LỆ ===");
        String validToken = service.generateAccessToken(username);
        System.out.println("Valid Token tạo ra: " + validToken);
        System.out.println("Trạng thái token: " + service.validateToken(validToken)); // Trả về true

        System.out.println("\n=== 2. MÔ PHỎNG KẺ TẤN CÔNG TẠO TOKEN GIẢ MẠO ===");
        // Kẻ tấn công cố gắng đoán khóa nhưng sai khóa (vì khóa đã an toàn và không bị lộ)
        String attackerWrongSecret = "AttackerGuessedWrongSecretKeyWhichIsAlsoLongEnough!";
        Key attackerKey = Keys.hmacShaKeyFor(attackerWrongSecret.getBytes());
        String forgedToken = Jwts.builder()
                .setSubject("admin") // Cố gắng mạo danh admin
                .setIssuedAt(new Date())
                .setExpiration(Date.from(Instant.now().plus(15, ChronoUnit.MINUTES)))
                .signWith(attackerKey, SignatureAlgorithm.HS256) // Ký bằng khóa sai
                .compact();
                
        System.out.println("Token giả mạo của Attacker: " + forgedToken);
        System.out.print("Hệ thống kiểm tra token giả mạo: ");
        boolean isForgedValid = service.validateToken(forgedToken);
        System.out.println("Kết quả: " + isForgedValid + " -> Hệ thống đã CHẶN thành công hacker!");

        System.out.println("\n=== 3. CHỨNG MINH THỜI GIAN HẾT HẠN (EXPIRATION) ===");
        // Mô phỏng tạo token sẽ hết hạn đúng sau 15 phút.
        // Tuy nhiên, để không phải block chương trình 15 phút trong lúc demo, ta tạo một token hết hạn trong 2 giây.
        // Bạn có thể đổi `testExpiry` thành 15 phút (`ChronoUnit.MINUTES`) và tăng thời gian ngủ của Thread.sleep lên để test thực tế.
        Instant now = Instant.now();
        Instant testExpiry = now.plus(2, ChronoUnit.SECONDS); // Demo với 2 giây thay vì 15 phút
        
        System.out.println("Đang tạo một token để test cơ chế hết hạn...");
        String expiringToken = Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(testExpiry))
                .signWith(service.getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
                
        System.out.println("Trạng thái ngay khi vừa tạo: " + service.validateToken(expiringToken));
        
        System.out.println("Chờ đợi để token hết hạn...");
        // Thread.sleep(15 * 60 * 1000); // Mã thật đợi 15 phút
        Thread.sleep(2500); // Demo: đợi 2.5 giây
        
        System.out.print("Kiểm tra lại sau khi hết hạn: ");
        boolean isExpiredTokenValid = service.validateToken(expiringToken);
        System.out.println("Kết quả: " + isExpiredTokenValid + " -> Token đã bị từ chối do hết thời gian sử dụng ngắn!");
    }
}
