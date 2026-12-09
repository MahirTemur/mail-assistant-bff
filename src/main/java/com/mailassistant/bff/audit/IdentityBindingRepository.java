package com.mailassistant.bff.audit;

import org.springframework.data.jpa.repository.JpaRepository;

public interface IdentityBindingRepository extends JpaRepository<IdentityBinding, String> {}
