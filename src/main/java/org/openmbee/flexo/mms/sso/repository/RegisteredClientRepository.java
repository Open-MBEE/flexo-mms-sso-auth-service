package org.openmbee.flexo.mms.sso.repository;

import org.openmbee.flexo.mms.sso.entity.RegisteredClient;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface RegisteredClientRepository extends JpaRepository<RegisteredClient, Long> {

    Optional<RegisteredClient> findByClientId(String clientId);
}
